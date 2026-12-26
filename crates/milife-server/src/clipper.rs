//! SSRF-hardened Web Clipper & XSS/tracker HTML-to-Markdown sanitizer (`ModuleId::WebClipper`).
//!
//! Security guarantees:
//! - Blocks loopback, RFC1918 private, link-local/cloud metadata (`169.254.0.0/16`),
//!   Tailscale CGNAT (`100.64.0.0/10`), IPv6 ULA/loopback/link-local, and IPv4-mapped IPv6
//!   addresses both syntactically AND after DNS resolution (including every redirect hop).
//! - Strips `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<svg>`, event-handler
//!   attributes, tracking images, and `javascript:`/`data:` links.
//! - Marks every clipped document `untrusted_external = true` so LLM reads taint the session.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use chrono::{DateTime, Utc};
use milife_core::ModuleId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::{
    AppState,
    auth::AuthenticatedDevice,
    records::{
        StoredRecord, actor_from_caller, create_record, list_active_records,
        require_module_enabled, soft_delete_record,
    },
};

const MAX_CLIP_HTML_BYTES: usize = 2 * 1024 * 1024; // 2 MiB cap
const MAX_REDIRECT_HOPS: usize = 3;

#[derive(Debug, Error)]
pub enum ClipperError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("blocked by SSRF policy: {0}")]
    SsrfBlocked(String),
    #[error("HTTP fetch failed: {0}")]
    FetchFailed(String),
    #[error("page exceeded max allowed clip size ({MAX_CLIP_HTML_BYTES} bytes)")]
    TooLarge,
}

/// Encrypted payload stored for every clipped webpage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebClipData {
    pub source_url: String,
    pub title: String,
    pub sanitized_markdown: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub clipped_at: DateTime<Utc>,
    /// Always `true`: signals to Phase 3 RAG/LLM gateway that reading this record taints the session.
    pub untrusted_external: bool,
}

#[derive(Debug, Deserialize)]
pub struct CreateClipRequest {
    pub url: String,
    pub title: Option<String>,
    /// Optional HTML submitted directly by an offline client / Android Share Sheet.
    pub raw_html: Option<String>,
    /// Optional Markdown submitted directly by client.
    pub markdown: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Mounts Web Clipper routes onto the API router.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/clips", get(list_clips).post(create_clip))
        .route("/api/v1/clips/{id}", axum::routing::delete(delete_clip))
}

async fn list_clips(
    State(state): State<AppState>,
) -> Result<Json<Vec<StoredRecord<WebClipData>>>, (StatusCode, String)> {
    let clips = list_active_records(&state, ModuleId::WebClipper, "web_clip").await?;
    Ok(Json(clips))
}

async fn create_clip(
    State(state): State<AppState>,
    Json(req): Json<CreateClipRequest>,
) -> Result<(StatusCode, Json<StoredRecord<serde_json::Value>>), (StatusCode, String)> {
    require_module_enabled(&state, ModuleId::WebClipper).await?;

    let validated_url =
        validate_public_clip_url(&req.url).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let (extracted_title, sanitized_markdown) = if let Some(html) = req.raw_html {
        let article = sanitize_html_to_markdown(&html);
        (article.title, article.markdown)
    } else if let Some(md) = req.markdown {
        (None, sanitize_plain_markdown(&md))
    } else {
        let html = fetch_public_html(&validated_url)
            .await
            .map_err(|e| match e {
                ClipperError::SsrfBlocked(_) | ClipperError::InvalidUrl(_) => {
                    (StatusCode::BAD_REQUEST, e.to_string())
                }
                ClipperError::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, e.to_string()),
                ClipperError::FetchFailed(_) => (StatusCode::BAD_GATEWAY, e.to_string()),
            })?;
        let article = sanitize_html_to_markdown(&html);
        (article.title, article.markdown)
    };

    let title = req
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(extracted_title)
        .unwrap_or_else(|| validated_url.to_string());

    let tags: Vec<String> = req
        .tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let data = WebClipData {
        source_url: validated_url.to_string(),
        title,
        sanitized_markdown,
        tags,
        clipped_at: Utc::now(),
        untrusted_external: true,
    };

    let created = create_record(&state, ModuleId::WebClipper, "web_clip", &data).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn delete_clip(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    caller: Option<axum::Extension<AuthenticatedDevice>>,
) -> Result<StatusCode, (StatusCode, String)> {
    soft_delete_record(
        &state,
        ModuleId::WebClipper,
        "web_clip",
        id,
        &actor_from_caller(caller),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Syntactically validates a URL before any DNS resolution or outbound fetch.
pub fn validate_public_clip_url(raw: &str) -> Result<Url, ClipperError> {
    let parsed = Url::parse(raw.trim()).map_err(|e| ClipperError::InvalidUrl(e.to_string()))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(ClipperError::SsrfBlocked(format!(
            "unsupported scheme `{scheme}`"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ClipperError::SsrfBlocked(
            "URLs with embedded credentials are forbidden".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ClipperError::InvalidUrl("missing host".into()))?
        .to_ascii_lowercase();
    let trimmed = host.trim_matches(['[', ']']);

    if is_blocked_hostname(trimmed) {
        return Err(ClipperError::SsrfBlocked(format!(
            "private or local hostname `{trimmed}` is forbidden"
        )));
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>()
        && !is_globally_routable_ip(ip)
    {
        return Err(ClipperError::SsrfBlocked(format!(
            "non-public IP `{ip}` is forbidden"
        )));
    }

    Ok(parsed)
}

/// Resolves DNS and verifies EVERY returned IP is globally routable before allowing connection.
pub async fn verify_dns_public(url: &Url) -> Result<(), ClipperError> {
    let host = url
        .host_str()
        .ok_or_else(|| ClipperError::InvalidUrl("missing host".into()))?;
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| ClipperError::FetchFailed(format!("DNS lookup failed: {e}")))?;

    let mut count = 0usize;
    for addr in addrs {
        count += 1;
        if !is_globally_routable_ip(addr.ip()) {
            return Err(ClipperError::SsrfBlocked(format!(
                "DNS for `{host}` resolved to non-public IP `{}`",
                addr.ip()
            )));
        }
    }
    if count == 0 {
        return Err(ClipperError::FetchFailed(format!(
            "DNS returned no addresses for `{host}`"
        )));
    }
    Ok(())
}

/// Fetches a public webpage while enforcing SSRF checks on every redirect hop and bounding bytes.
async fn fetch_public_html(initial_url: &Url) -> Result<String, ClipperError> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("MiLife-WebClipper/0.1 (+https://github.com/petesz03/milife)")
        .build()
        .map_err(|e| ClipperError::FetchFailed(e.to_string()))?;

    let mut current = initial_url.clone();
    for _ in 0..=MAX_REDIRECT_HOPS {
        validate_public_clip_url(current.as_str())?;
        verify_dns_public(&current).await?;

        let resp = client
            .get(current.clone())
            .send()
            .await
            .map_err(|e| ClipperError::FetchFailed(e.to_string()))?;

        if resp.status().is_redirection() {
            let Some(loc) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            else {
                return Err(ClipperError::FetchFailed(
                    "redirect missing Location header".into(),
                ));
            };
            current = current
                .join(loc)
                .map_err(|e| ClipperError::InvalidUrl(e.to_string()))?;
            continue;
        }

        if !resp.status().is_success() {
            return Err(ClipperError::FetchFailed(format!(
                "upstream returned HTTP {}",
                resp.status()
            )));
        }

        if let Some(len) = resp.content_length()
            && usize::try_from(len).unwrap_or(usize::MAX) > MAX_CLIP_HTML_BYTES
        {
            return Err(ClipperError::TooLarge);
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ClipperError::FetchFailed(e.to_string()))?;
        if bytes.len() > MAX_CLIP_HTML_BYTES {
            return Err(ClipperError::TooLarge);
        }

        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }

    Err(ClipperError::FetchFailed("too many redirects".into()))
}

fn is_blocked_hostname(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".ts.net")
        || host.ends_with(".internal")
        || host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld == "local" || tld == "lan" || tld == "home")
}

/// Returns `true` ONLY for globally routable public IP addresses.
/// Explicitly rejects loopback, RFC1918, Tailscale CGNAT (`100.64.0.0/10`),
/// link-local/cloud metadata (`169.254.0.0/16`), IPv6 ULA (`fc00::/7`),
/// IPv6 link-local (`fe80::/10`), and IPv4-mapped IPv6 addresses pointing to private ranges.
#[must_use]
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            is_public_ipv6(v6)
        }
    }
}

const fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let is_cgnat_or_tailscale = a == 100 && (b & 0b1100_0000) == 0b0100_0000; // 100.64.0.0/10
    let is_benchmark = a == 198 && (b == 18 || b == 19); // 198.18.0.0/15
    let is_doc = (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113);
    let is_reserved = a >= 240 || a == 0;

    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_unspecified()
        && !is_cgnat_or_tailscale
        && !is_benchmark
        && !is_doc
        && !is_reserved
}

const fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !is_ula && !is_link_local
}

/// Sanitized output extracted from an untrusted HTML page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedArticle {
    pub title: Option<String>,
    pub markdown: String,
}

/// Strips dangerous tags (`<script>`, `<style>`, `<iframe>`, `<svg>`, `<object>`, `<embed>`),
/// event handlers, tracking pixels, and unsafe `javascript:`/`data:` URIs, returning clean Markdown.
#[must_use]
pub fn sanitize_html_to_markdown(html: &str) -> SanitizedArticle {
    let title = extract_tag_inner_text(html, "title").map(|t| decode_basic_entities(t.trim()));

    let mut cleaned = html.to_string();
    for tag in [
        "script", "style", "noscript", "iframe", "object", "embed", "svg",
    ] {
        cleaned = strip_tag_block(&cleaned, tag);
    }

    let mut markdown = String::with_capacity(cleaned.len().min(32 * 1024));
    let mut chars = cleaned.char_indices().peekable();
    let mut active_link: Option<String> = None;

    while let Some((idx, ch)) = chars.next() {
        if ch == '<' {
            let rest = &cleaned[idx..];
            if let Some(close_rel) = rest.find('>') {
                let tag_raw = &rest[1..close_rel];
                handle_html_tag(tag_raw, &mut markdown, &mut active_link);
                let end_pos = idx + close_rel;
                while chars.peek().is_some_and(|&(i, _)| i <= end_pos) {
                    chars.next();
                }
                continue;
            }
        }
        markdown.push(ch);
    }

    let decoded = decode_basic_entities(&markdown);
    SanitizedArticle {
        title: title.filter(|t| !t.is_empty()),
        markdown: collapse_whitespace(&decoded),
    }
}

fn handle_html_tag(tag_raw: &str, out: &mut String, active_link: &mut Option<String>) {
    let trimmed = tag_raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('!') {
        return;
    }
    let is_closing = trimmed.starts_with('/');
    let body = trimmed.trim_start_matches('/').trim();
    let name = body
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();

    match (is_closing, name.as_str()) {
        (false, "h1") => out.push_str("\n\n# "),
        (false, "h2") => out.push_str("\n\n## "),
        (false, "h3" | "h4") => out.push_str("\n\n### "),
        (false, "li") => out.push_str("\n- "),
        (false, "blockquote") => out.push_str("\n> "),
        (false, "p" | "div" | "article" | "section" | "br")
        | (true, "h1" | "h2" | "h3" | "h4" | "p" | "div" | "li" | "blockquote") => {
            out.push('\n');
        }
        (false, "a") => {
            if let Some(href) = extract_safe_href(body) {
                out.push('[');
                *active_link = Some(href);
            }
        }
        (true, "a") => {
            if let Some(href) = active_link.take() {
                out.push_str("](");
                out.push_str(&href);
                out.push(')');
            }
        }
        _ => {}
    }
}

fn extract_safe_href(tag_body: &str) -> Option<String> {
    let lower = tag_body.to_ascii_lowercase();
    let pos = lower.find("href=")?;
    let after = tag_body[pos + 5..].trim_start();
    let raw = if let Some(stripped) = after.strip_prefix('"') {
        stripped.split('"').next()?
    } else if let Some(stripped) = after.strip_prefix('\'') {
        stripped.split('\'').next()?
    } else {
        after.split_whitespace().next()?
    };

    let url = Url::parse(raw.trim()).ok()?;
    if matches!(url.scheme(), "http" | "https") {
        Some(url.to_string())
    } else {
        None
    }
}

fn strip_tag_block(input: &str, tag: &str) -> String {
    let open_pat = format!("<{tag}");
    let close_pat = format!("</{tag}>");
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while cursor < input.len() {
        let slice = &input[cursor..];
        let lower = slice.to_ascii_lowercase();
        let Some(rel_start) = lower.find(&open_pat) else {
            out.push_str(slice);
            break;
        };
        out.push_str(&slice[..rel_start]);
        let after_open = &lower[rel_start + open_pat.len()..];
        if let Some(rel_close) = after_open.find(&close_pat) {
            cursor += rel_start + open_pat.len() + rel_close + close_pat.len();
        } else if let Some(rel_end) = after_open.find('>') {
            cursor += rel_start + open_pat.len() + rel_end + 1;
        } else {
            break;
        }
    }
    out
}

fn extract_tag_inner_text<'a>(html: &'a str, tag: &str) -> Option<&'a str> {
    let lower = html.to_ascii_lowercase();
    let open_pat = format!("<{tag}");
    let close_pat = format!("</{tag}>");
    let start = lower.find(&open_pat)?;
    let gt = lower[start..].find('>')? + start + 1;
    let end = lower[gt..].find(&close_pat)? + gt;
    Some(&html[gt..end])
}

fn sanitize_plain_markdown(md: &str) -> String {
    let stripped = strip_tag_block(md, "script");
    stripped
        .replace("javascript:", "")
        .replace("vbscript:", "")
        .trim()
        .to_string()
}

fn decode_basic_entities(s: &str) -> String {
    s.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn collapse_whitespace(input: &str) -> String {
    let mut lines = Vec::new();
    let mut prev_blank = false;
    for raw_line in input.lines() {
        let collapsed: String = raw_line.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() {
            if !prev_blank && !lines.is_empty() {
                lines.push(String::new());
            }
            prev_blank = true;
        } else {
            lines.push(collapsed);
            prev_blank = false;
        }
    }
    lines.join("\n").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_loopback_private_tailscale_metadata_and_ipv6_mapped() {
        let blocked = [
            "http://127.0.0.1/admin",
            "http://localhost:8443/api/v1/health",
            "http://10.0.0.1/secret",
            "http://172.16.0.5/internal",
            "http://192.168.1.1/router",
            "http://169.254.169.254/latest/meta-data",
            "http://100.64.0.1/tailscale-node",
            "http://100.100.100.100/magicdns",
            "http://mybox.tail1234.ts.net/",
            "http://[::1]/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:100.64.1.2]/",
            "file:///etc/passwd",
            "https://user:pass@example.com/page",
        ];

        for url in blocked {
            assert!(
                validate_public_clip_url(url).is_err(),
                "expected SSRF guard to block `{url}`"
            );
        }

        assert!(validate_public_clip_url("https://example.com/article").is_ok());
        assert!(validate_public_clip_url("https://1.1.1.1/").is_ok());
    }

    #[test]
    fn sanitizer_strips_scripts_event_handlers_trackers_and_javascript_links() {
        let malicious_html = r#"
        <html>
          <head>
            <title>Safe &amp; Clean Title</title>
            <script>alert('xss')</script>
            <style>body { display: none; }</style>
          </head>
          <body>
            <h1 onclick="steal()">Heading One</h1>
            <p>Hello <a href="https://example.org/docs">good link</a> and <a href="javascript:alert(1)">bad link</a>.</p>
            <img src="https://tracker.evil/pixel.gif" onerror="pwn()" />
            <iframe src="https://evil.example/frame">frame text</iframe>
            <svg><script>evil()</script></svg>
          </body>
        </html>
        "#;

        let article = sanitize_html_to_markdown(malicious_html);
        assert_eq!(article.title.as_deref(), Some("Safe & Clean Title"));
        assert!(article.markdown.contains("# Heading One"));
        assert!(
            article
                .markdown
                .contains("[good link](https://example.org/docs)")
        );
        assert!(!article.markdown.contains("alert("));
        assert!(!article.markdown.contains("javascript:"));
        assert!(!article.markdown.contains("onclick"));
        assert!(!article.markdown.contains("tracker.evil"));
        assert!(!article.markdown.contains("frame text"));
    }
}
