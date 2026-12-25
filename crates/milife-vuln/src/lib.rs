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
}
