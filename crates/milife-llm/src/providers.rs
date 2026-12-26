//! Hardened LLM provider configuration and OpenAI-compatible / `OpenRouter` HTTP client.
//!
//! Security guarantees:
//! - Strict URL validation: HTTPS required for any non-loopback endpoint, rejects embedded
//!   credentials, rejects query/fragment injection, blocks cloud metadata & link-local IPs.
//! - Disabled HTTP redirects to prevent SSRF redirect bypasses.
//! - Bounded request timeouts and response byte limits to protect the 4-core / 8 GB RAM host.
//! - Masked API key display (never logs or returns raw secrets).

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

pub const DEFAULT_OLLAMA_BASE_URL: &str = "http://127.0.0.1:11434/v1";
pub const DEFAULT_OPENROUTER_BASE_URL: &str = "https://openrouter.ai/api/v1";
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
pub const MAX_ALLOWED_RESPONSE_BYTES: usize = 8 * 1024 * 1024; // 8 MiB

/// Supported LLM inference backend kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProviderKind {
    /// Local Ollama / `llama.cpp` server on loopback.
    #[serde(rename = "local_ollama")]
    LocalOllama,
    /// Any OpenAI-compatible `/v1/chat/completions` server (local or remote HTTPS).
    #[serde(rename = "openai_compatible")]
    OpenAiCompatible,
    /// `OpenRouter` (`https://openrouter.ai/api/v1`) multi-model gateway.
    #[serde(rename = "openrouter")]
    OpenRouter,
}

impl ProviderKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOllama => "local_ollama",
            Self::OpenAiCompatible => "openai_compatible",
            Self::OpenRouter => "openrouter",
        }
    }

    #[must_use]
    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::LocalOllama => DEFAULT_OLLAMA_BASE_URL,
            Self::OpenAiCompatible => "https://api.openai.com/v1",
            Self::OpenRouter => DEFAULT_OPENROUTER_BASE_URL,
        }
    }
}

/// Network locality classification returned by [`validate_provider_endpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointLocality {
    LocalLoopback,
    PrivateOrTailscale,
    ExternalPublic,
}

/// Non-secret metadata for a configured LLM provider (safe to return via API).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub id: Uuid,
    pub name: String,
    pub kind: ProviderKind,
    pub base_url: String,
    pub default_model: String,
    pub enabled: bool,
    pub allow_external_egress: bool,
    pub has_api_key: bool,
    pub api_key_masked: Option<String>,
    pub timeout_secs: u64,
    pub max_response_bytes: usize,
    pub openrouter_referer: Option<String>,
    pub openrouter_title: Option<String>,
    pub locality: EndpointLocality,
}

/// Errors produced when validating or invoking an LLM provider endpoint.
#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("invalid endpoint URL: {0}")]
    InvalidUrl(String),
    #[error("endpoint blocked by security policy: {0}")]
    SecurityViolation(String),
    #[error("HTTP request to LLM provider failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("LLM provider returned HTTP {status}: {body}")]
    UpstreamStatus { status: u16, body: String },
    #[error("LLM provider response exceeded max allowed size of {limit} bytes")]
    ResponseTooLarge { limit: usize },
    #[error("malformed LLM provider response: {0}")]
    InvalidResponse(String),
}

/// Validates a provider's base URL against SSRF, plaintext credential, and egress policies.
pub fn validate_provider_endpoint(
    kind: ProviderKind,
    raw_url: &str,
    allow_external_egress: bool,
) -> Result<EndpointLocality, ProviderError> {
    let parsed =
        Url::parse(raw_url.trim()).map_err(|e| ProviderError::InvalidUrl(e.to_string()))?;

    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(ProviderError::SecurityViolation(format!(
            "unsupported URL scheme `{scheme}`; only https (or localhost http) allowed"
        )));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ProviderError::SecurityViolation(
            "embedded credentials in endpoint URL are forbidden; pass API key separately".into(),
        ));
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ProviderError::SecurityViolation(
            "endpoint base URL must not contain query parameters or fragments".into(),
        ));
    }

    let host_str = parsed
        .host_str()
        .ok_or_else(|| ProviderError::InvalidUrl("missing host".into()))?;
    let host_lower = host_str.to_ascii_lowercase();

    let locality = classify_host(&host_lower)?;

    if kind == ProviderKind::OpenRouter {
        if scheme != "https" {
            return Err(ProviderError::SecurityViolation(
                "OpenRouter endpoint must use https://".into(),
            ));
        }
        if host_lower != "openrouter.ai" && !host_lower.ends_with(".openrouter.ai") {
            return Err(ProviderError::SecurityViolation(
                "OpenRouter provider host must be openrouter.ai".into(),
            ));
        }
        if !allow_external_egress {
            return Err(ProviderError::SecurityViolation(
                "OpenRouter requires explicit allow_external_egress acknowledgement".into(),
            ));
        }
        return Ok(EndpointLocality::ExternalPublic);
    }

    match locality {
        EndpointLocality::LocalLoopback => Ok(locality),
        EndpointLocality::PrivateOrTailscale => {
            if scheme != "https" {
                return Err(ProviderError::SecurityViolation(
                    "non-loopback private/Tailscale endpoints must use https:// to protect bearer keys"
                        .into(),
                ));
            }
            Ok(locality)
        }
        EndpointLocality::ExternalPublic => {
            if kind == ProviderKind::LocalOllama {
                return Err(ProviderError::SecurityViolation(
                    "local_ollama provider cannot target public internet hosts; use openai_compatible instead".into(),
                ));
            }
            if scheme != "https" {
                return Err(ProviderError::SecurityViolation(
                    "external OpenAI-compatible endpoints must use https://".into(),
                ));
            }
            if !allow_external_egress {
                return Err(ProviderError::SecurityViolation(
                    "external endpoint requires explicit allow_external_egress acknowledgement"
                        .into(),
                ));
            }
            Ok(locality)
        }
    }
}

fn classify_host(host: &str) -> Result<EndpointLocality, ProviderError> {
    let trimmed = host.trim_matches(['[', ']']);
    if trimmed == "localhost" || trimmed.ends_with(".localhost") {
        return Ok(EndpointLocality::LocalLoopback);
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return classify_ip(ip);
    }

    if trimmed.ends_with(".ts.net") || trimmed.rsplit('.').next().is_some_and(|tld| tld == "local")
    {
        return Ok(EndpointLocality::PrivateOrTailscale);
    }

    Ok(EndpointLocality::ExternalPublic)
}

fn classify_ip(ip: IpAddr) -> Result<EndpointLocality, ProviderError> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_link_local() || v4.is_broadcast() || v4.is_multicast() {
                return Err(ProviderError::SecurityViolation(format!(
                    "blocked unsafe IPv4 target `{v4}` (link-local/metadata/unspecified)"
                )));
            }
            if v4.is_loopback() {
                return Ok(EndpointLocality::LocalLoopback);
            }
            if v4.is_private() || is_tailscale_cgnat(v4) {
                return Ok(EndpointLocality::PrivateOrTailscale);
            }
            Ok(EndpointLocality::ExternalPublic)
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || is_ipv6_link_local(v6) || v6.is_multicast() {
                return Err(ProviderError::SecurityViolation(format!(
                    "blocked unsafe IPv6 target `{v6}` (link-local/unspecified)"
                )));
            }
            if v6.is_loopback() {
                return Ok(EndpointLocality::LocalLoopback);
            }
            if is_ipv6_unique_local(v6) {
                return Ok(EndpointLocality::PrivateOrTailscale);
            }
            Ok(EndpointLocality::ExternalPublic)
        }
    }
}

const fn is_tailscale_cgnat(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (b & 0b1100_0000) == 0b0100_0000 // 100.64.0.0/10
}

const fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

const fn is_ipv6_unique_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// Masks a secret API key for safe display in API responses and UI.
#[must_use]
pub fn mask_api_key(secret: &str) -> String {
    let trimmed = secret.trim();
    if trimmed.len() <= 4 {
        return "••••".into();
    }
    let suffix = &trimmed[trimmed.len() - 4..];
    format!("••••{suffix}")
}

/// Standard OpenAI-compatible chat message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

/// Request payload sent to `/chat/completions`.
#[derive(Debug, Clone, Serialize)]
pub struct ChatCompletionRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
}

/// Parsed chat completion response.
#[derive(Debug, Clone, Deserialize)]
pub struct ChatCompletionResponse {
    pub id: Option<String>,
    pub model: Option<String>,
    pub choices: Vec<ChatChoice>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChatChoice {
    pub index: usize,
    pub message: ChatMessage,
    pub finish_reason: Option<String>,
}

/// Hardened HTTP client supporting local Ollama, OpenAI-compatible APIs, and `OpenRouter`.
pub struct OpenAiCompatibleClient {
    config: ProviderConfig,
    api_key: Option<String>,
    http: reqwest::Client,
}

impl OpenAiCompatibleClient {
    /// Builds a hardened client after re-validating the endpoint URL and bounds.
    pub fn new(config: ProviderConfig, api_key: Option<String>) -> Result<Self, ProviderError> {
        validate_provider_endpoint(config.kind, &config.base_url, config.allow_external_egress)?;
        let timeout = Duration::from_secs(config.timeout_secs.clamp(5, 180));
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(config.locality != EndpointLocality::LocalLoopback)
            .build()?;

        Ok(Self {
            config,
            api_key,
            http,
        })
    }

    /// Computes the normalized chat-completions URL for this provider.
    #[must_use]
    pub fn chat_completions_url(&self) -> String {
        let base = self.config.base_url.trim_end_matches('/');
        format!("{base}/chat/completions")
    }

    /// Sends a bounded chat completion request with strict TLS and size checks.
    pub async fn chat_completions(
        &self,
        request: &ChatCompletionRequest,
    ) -> Result<ChatCompletionResponse, ProviderError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        if let Some(key) = &self.api_key
            && !key.trim().is_empty()
        {
            let value = HeaderValue::from_str(&format!("Bearer {}", key.trim()))
                .map_err(|e| ProviderError::InvalidUrl(e.to_string()))?;
            headers.insert(AUTHORIZATION, value);
        }

        if self.config.kind == ProviderKind::OpenRouter {
            if let Some(referer) = &self.config.openrouter_referer
                && let Ok(val) = HeaderValue::from_str(referer)
            {
                headers.insert(HeaderName::from_static("http-referer"), val);
            }
            let title = self
                .config
                .openrouter_title
                .as_deref()
                .unwrap_or("MiLife Hub");
            if let Ok(val) = HeaderValue::from_str(title) {
                headers.insert(HeaderName::from_static("x-title"), val);
            }
        }

        let resp = self
            .http
            .post(self.chat_completions_url())
            .headers(headers)
            .json(request)
            .send()
            .await?;

        let status = resp.status();
        let max_bytes = self
            .config
            .max_response_bytes
            .clamp(1024, MAX_ALLOWED_RESPONSE_BYTES);
        if let Some(len) = resp.content_length()
            && usize::try_from(len).unwrap_or(usize::MAX) > max_bytes
        {
            return Err(ProviderError::ResponseTooLarge { limit: max_bytes });
        }

        let bytes = resp.bytes().await?;
        if bytes.len() > max_bytes {
            return Err(ProviderError::ResponseTooLarge { limit: max_bytes });
        }

        if !status.is_success() {
            let preview = String::from_utf8_lossy(&bytes);
            return Err(ProviderError::UpstreamStatus {
                status: status.as_u16(),
                body: preview.chars().take(512).collect(),
            });
        }

        serde_json::from_slice(&bytes).map_err(|e| ProviderError::InvalidResponse(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_local_openai_and_openrouter_endpoints() {
        assert_eq!(
            validate_provider_endpoint(
                ProviderKind::LocalOllama,
                "http://127.0.0.1:11434/v1",
                false
            )
            .expect("local ollama ok"),
            EndpointLocality::LocalLoopback
        );

        assert_eq!(
            validate_provider_endpoint(
                ProviderKind::OpenRouter,
                "https://openrouter.ai/api/v1",
                true
            )
            .expect("openrouter https ok"),
            EndpointLocality::ExternalPublic
        );

        assert_eq!(
            validate_provider_endpoint(
                ProviderKind::OpenAiCompatible,
                "https://api.openai.com/v1",
                true
            )
            .expect("openai compatible https ok"),
            EndpointLocality::ExternalPublic
        );
    }

    #[test]
    fn blocks_ssrf_plaintext_remote_and_embedded_creds() {
        // Cloud metadata SSRF
        assert!(
            validate_provider_endpoint(
                ProviderKind::OpenAiCompatible,
                "http://169.254.169.254/latest/meta-data",
                true
            )
            .is_err()
        );

        // Plaintext HTTP to remote OpenAI-compatible host
        assert!(
            validate_provider_endpoint(
                ProviderKind::OpenAiCompatible,
                "http://api.openai.com/v1",
                true
            )
            .is_err()
        );

        // Embedded credentials in URL
        assert!(
            validate_provider_endpoint(
                ProviderKind::OpenAiCompatible,
                "https://user:secret@api.openai.com/v1",
                true
            )
            .is_err()
        );

        // OpenRouter without explicit external egress opt-in
        assert!(
            validate_provider_endpoint(
                ProviderKind::OpenRouter,
                "https://openrouter.ai/api/v1",
                false
            )
            .is_err()
        );

        // OpenRouter pointed at spoofed host
        assert!(
            validate_provider_endpoint(
                ProviderKind::OpenRouter,
                "https://evil-openrouter.example/api/v1",
                true
            )
            .is_err()
        );
    }

    #[test]
    fn masks_api_keys_without_leaking_prefix() {
        assert_eq!(mask_api_key("sk-or-v1-1234567890abcd"), "••••abcd");
        assert_eq!(mask_api_key("abc"), "••••");
    }
}
