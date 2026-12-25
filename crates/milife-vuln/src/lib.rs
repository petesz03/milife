//! Daily dependency and host-binary vulnerability scanner.
//!
//! Parses pinned lockfiles (`Cargo.lock`, `package-lock.json`) and host tool
//! manifests (`tailscale`, `ffmpeg`, `restic`, `rclone`, `ollama`) and queries
//! the OSV.dev batch API to populate the `MiLife` Security Dashboard.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const OSV_QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";

#[derive(Debug, Error)]
pub enum VulnError {
    #[error("failed to parse lockfile: {0}")]
    ParseError(String),
    #[error("HTTP request to vulnerability feed failed: {0}")]
    Http(#[from] reqwest::Error),
}

/// Software component inventoried for daily CVE/advisory checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub source: String,
}

/// Summary of an advisory returned by OSV / `RustSec` / GHSA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnerabilityFinding {
    pub advisory_id: String,
    pub component: Component,
    pub summary: String,
    pub modified: Option<String>,
}

/// Result of a full daily vulnerability scan run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_at: DateTime<Utc>,
    pub components_checked: usize,
    pub findings: Vec<VulnerabilityFinding>,
}

/// Minimal dependency-free parser for `Cargo.lock` `[[package]]` entries.
#[must_use]
pub fn parse_cargo_lock(content: &str) -> Vec<Component> {
    let mut components = Vec::new();
    let mut in_package = false;
    let mut current_name: Option<String> = None;
    let mut current_version: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            if let (Some(name), Some(version)) = (current_name.take(), current_version.take()) {
                components.push(Component {
                    ecosystem: "crates.io".into(),
                    name,
                    version,
                    source: "Cargo.lock".into(),
                });
            }
            in_package = true;
            continue;
        }
        if line.starts_with('[') {
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = ") {
            current_name = Some(rest.trim_matches('"').to_string());
        } else if let Some(rest) = line.strip_prefix("version = ") {
            current_version = Some(rest.trim_matches('"').to_string());
        }
    }

    if let (Some(name), Some(version)) = (current_name, current_version) {
        components.push(Component {
            ecosystem: "crates.io".into(),
            name,
            version,
            source: "Cargo.lock".into(),
        });
    }

    components
}

/// Parses npm `package-lock.json` (lockfileVersion 2/3) `packages` map.
pub fn parse_package_lock(content: &str) -> Result<Vec<Component>, VulnError> {
    let root: serde_json::Value =
        serde_json::from_str(content).map_err(|e| VulnError::ParseError(e.to_string()))?;
    let mut components = Vec::new();

    if let Some(packages) = root.get("packages").and_then(serde_json::Value::as_object) {
        for (path, entry) in packages {
            if path.is_empty() {
                continue;
            }
            let Some(version) = entry.get("version").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let name = path
                .rsplit("node_modules/")
                .next()
                .unwrap_or(path)
                .to_string();
            components.push(Component {
                ecosystem: "npm".into(),
                name,
                version: version.to_string(),
                source: "package-lock.json".into(),
            });
        }
    }

    Ok(components)
}

#[derive(Debug, Serialize)]
struct OsvBatchRequest {
    queries: Vec<OsvQuery>,
}

#[derive(Debug, Serialize)]
struct OsvQuery {
    package: OsvPackage,
    version: String,
}

#[derive(Debug, Serialize)]
struct OsvPackage {
    name: String,
    ecosystem: String,
}

#[derive(Debug, Deserialize)]
struct OsvBatchResponse {
    results: Vec<OsvQueryResult>,
}

#[derive(Debug, Deserialize)]
struct OsvQueryResult {
    #[serde(default)]
    vulns: Vec<OsvVulnStub>,
}

#[derive(Debug, Deserialize)]
struct OsvVulnStub {
    id: String,
    #[serde(default)]
    modified: Option<String>,
}

/// Client for querying the OSV.dev batch vulnerability endpoint.
pub struct OsvClient {
    http: reqwest::Client,
    endpoint: String,
}

impl Default for OsvClient {
    fn default() -> Self {
        Self {
            http: reqwest::Client::new(),
            endpoint: OSV_QUERYBATCH_URL.to_string(),
        }
    }
}

impl OsvClient {
    #[must_use]
    pub fn with_endpoint(endpoint: impl Into<String>) -> Self {
        Self {
            http: reqwest::Client::new(),
            endpoint: endpoint.into(),
        }
    }

    /// Queries OSV.dev in chunks of 500 packages and returns a consolidated [`ScanReport`].
    pub async fn scan_components(&self, components: &[Component]) -> Result<ScanReport, VulnError> {
        let mut findings = Vec::new();

        for chunk in components.chunks(500) {
            let req = OsvBatchRequest {
                queries: chunk
                    .iter()
                    .map(|c| OsvQuery {
                        package: OsvPackage {
                            name: c.name.clone(),
                            ecosystem: c.ecosystem.clone(),
                        },
                        version: c.version.clone(),
                    })
                    .collect(),
            };

            let resp: OsvBatchResponse = self
                .http
                .post(&self.endpoint)
                .json(&req)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;

            for (component, result) in chunk.iter().zip(resp.results) {
                for vuln in result.vulns {
                    findings.push(VulnerabilityFinding {
                        advisory_id: vuln.id,
                        component: component.clone(),
                        summary: format!(
                            "Advisory detected for {}@{} ({})",
                            component.name, component.version, component.ecosystem
                        ),
                        modified: vuln.modified,
                    });
                }
            }
        }

        Ok(ScanReport {
            scanned_at: Utc::now(),
            components_checked: components.len(),
            findings,
        })
    }
}

/// Severity rating for security posture and vulnerability audit findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecuritySeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Snapshot of a configured LLM provider submitted for daily security/vulnerability auditing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAuditTarget {
    pub name: String,
    pub kind: String,
    pub base_url: String,
    pub enabled: bool,
    pub has_api_key: bool,
    pub allow_external_egress: bool,
    pub timeout_secs: u64,
    pub max_response_bytes: usize,
}

/// Finding emitted when auditing configured LLM endpoints (`OpenAI`-compatible, `OpenRouter`, local).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSecurityFinding {
    pub check_id: String,
    pub provider_name: String,
    pub severity: SecuritySeverity,
    pub message: String,
    pub remediation: String,
}

/// Audits configured LLM provider endpoints for TLS, SSRF, credential hygiene,
/// external data-egress posture, and host resource-exhaustion risks.
#[must_use]
pub fn audit_llm_providers(targets: &[ProviderAuditTarget]) -> Vec<EndpointSecurityFinding> {
    let mut findings = Vec::new();
    for target in targets {
        audit_single_provider(target, &mut findings);
    }
    findings
}

fn audit_single_provider(
    target: &ProviderAuditTarget,
    findings: &mut Vec<EndpointSecurityFinding>,
) {
    let Ok(parsed) = url::Url::parse(target.base_url.trim()) else {
        findings.push(EndpointSecurityFinding {
            check_id: "LLM-URL-001".into(),
            provider_name: target.name.clone(),
            severity: SecuritySeverity::High,
            message: "Configured LLM endpoint URL cannot be parsed".into(),
            remediation: "Fix or delete the malformed provider URL in Settings.".into(),
        });
        return;
    };

    if !parsed.username().is_empty() || parsed.password().is_some() {
        findings.push(EndpointSecurityFinding {
                check_id: "LLM-CRED-001".into(),
                provider_name: target.name.clone(),
                severity: SecuritySeverity::Critical,
                message: "Endpoint URL contains embedded credentials".into(),
                remediation:
                    "Remove username/password from the URL and store the API key encrypted in the vault."
                        .into(),
            });
    }

    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    let trimmed_host = host.trim_matches(['[', ']']);
    let is_loopback = trimmed_host == "localhost"
        || trimmed_host.ends_with(".localhost")
        || trimmed_host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());

    if let Ok(ip) = trimmed_host.parse::<std::net::IpAddr>() {
        let is_metadata_or_link_local = match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if is_metadata_or_link_local {
            findings.push(EndpointSecurityFinding {
                    check_id: "LLM-SSRF-001".into(),
                    provider_name: target.name.clone(),
                    severity: SecuritySeverity::Critical,
                    message: format!("Endpoint targets link-local/metadata address `{ip}`"),
                    remediation: "Remove this provider immediately; link-local metadata endpoints are an SSRF hazard.".into(),
                });
        }
    }

    if !is_loopback && parsed.scheme() != "https" {
        findings.push(EndpointSecurityFinding {
                check_id: "LLM-TLS-001".into(),
                provider_name: target.name.clone(),
                severity: SecuritySeverity::Critical,
                message: "Non-loopback LLM endpoint does not use HTTPS".into(),
                remediation:
                    "Switch the endpoint to https:// so prompts and bearer API keys are encrypted in transit."
                        .into(),
            });
    }

    if target.kind == "openrouter" && host != "openrouter.ai" && !host.ends_with(".openrouter.ai") {
        findings.push(EndpointSecurityFinding {
            check_id: "LLM-HOST-001".into(),
            provider_name: target.name.clone(),
            severity: SecuritySeverity::High,
            message: format!("OpenRouter provider points to unexpected host `{host}`"),
            remediation: "Point OpenRouter providers strictly to https://openrouter.ai/api/v1."
                .into(),
        });
    }

    audit_auth_egress_and_limits(target, is_loopback, findings);
}

fn audit_auth_egress_and_limits(
    target: &ProviderAuditTarget,
    is_loopback: bool,
    findings: &mut Vec<EndpointSecurityFinding>,
) {
    if !is_loopback && !target.has_api_key {
        findings.push(EndpointSecurityFinding {
            check_id: "LLM-AUTH-001".into(),
            provider_name: target.name.clone(),
            severity: SecuritySeverity::Medium,
            message: "Remote LLM endpoint has no API key configured".into(),
            remediation:
                "Configure an API key (stored encrypted in the PQ vault) or verify the remote endpoint enforces authentication."
                    .into(),
        });
    }

    if target.enabled && !is_loopback {
        findings.push(EndpointSecurityFinding {
            check_id: "LLM-EGRESS-001".into(),
            provider_name: target.name.clone(),
            severity: SecuritySeverity::Info,
            message: format!(
                "External provider `{}` ({}) is enabled; prompts for active modules leave your Tailscale host",
                target.name, target.kind
            ),
            remediation:
                "Keep sensitive modules disabled in Settings or enable `require_confirmation_for_all_tools` when using external endpoints."
                    .into(),
        });
    }

    if target.timeout_secs > 180 || target.max_response_bytes > 8 * 1024 * 1024 {
        findings.push(EndpointSecurityFinding {
            check_id: "LLM-DOS-001".into(),
            provider_name: target.name.clone(),
            severity: SecuritySeverity::Medium,
            message: "Provider timeout or response size cap exceeds 4-core/8GB host safety bounds"
                .into(),
            remediation: "Keep timeout <= 180s and max_response_bytes <= 8 MiB.".into(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_lock_packages() {
        let sample = r#"
version = 4

[[package]]
name = "axum"
version = "0.8.9"

[[package]]
name = "milife-core"
version = "0.1.0"
"#;
        let comps = parse_cargo_lock(sample);
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0].name, "axum");
        assert_eq!(comps[0].version, "0.8.9");
        assert_eq!(comps[0].ecosystem, "crates.io");
    }

    #[test]
    fn parses_npm_package_lock_v3() {
        let sample = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "milife-web", "version": "0.1.0" },
    "node_modules/react": { "version": "19.0.0" },
    "node_modules/@types/react": { "version": "19.0.1" }
  }
}"#;
        let comps = parse_package_lock(sample).expect("parse lockfile");
        assert_eq!(comps.len(), 2);
        assert!(
            comps
                .iter()
                .any(|c| c.name == "react" && c.version == "19.0.0")
        );
        assert!(
            comps
                .iter()
                .any(|c| c.name == "@types/react" && c.version == "19.0.1")
        );
    }

    #[test]
    fn audits_insecure_llm_endpoints_and_flags_critical_issues() {
        let targets = vec![
            ProviderAuditTarget {
                name: "bad-remote".into(),
                kind: "openai_compatible".into(),
                base_url: "http://user:pass@169.254.169.254/v1".into(),
                enabled: true,
                has_api_key: false,
                allow_external_egress: true,
                timeout_secs: 300,
                max_response_bytes: 2 * 1024 * 1024,
            },
            ProviderAuditTarget {
                name: "good-openrouter".into(),
                kind: "openrouter".into(),
                base_url: "https://openrouter.ai/api/v1".into(),
                enabled: true,
                has_api_key: true,
                allow_external_egress: true,
                timeout_secs: 60,
                max_response_bytes: 2 * 1024 * 1024,
            },
        ];

        let findings = audit_llm_providers(&targets);
        assert!(
            findings
                .iter()
                .any(|f| f.check_id == "LLM-CRED-001" && f.severity == SecuritySeverity::Critical)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.check_id == "LLM-SSRF-001" && f.severity == SecuritySeverity::Critical)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.check_id == "LLM-TLS-001" && f.severity == SecuritySeverity::Critical)
        );
        assert!(findings.iter().any(|f| f.check_id == "LLM-DOS-001"));
        assert!(
            findings
                .iter()
                .filter(|f| f.provider_name == "good-openrouter")
                .all(|f| f.severity == SecuritySeverity::Info)
        );
    }
}
