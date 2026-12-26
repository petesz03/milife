//! Encrypted Unified Search & Local RAG Engine.
//!
//! # Security & Privacy Guarantees
//! - **Zero plaintext index on disk:** Active records remain encrypted at rest in `records_state`
//!   and are decrypted strictly in memory for enabled modules only.
//! - **Hard Feature-Flag Isolation:** Disabled modules are excluded *before* SQL retrieval and
//!   decryption, guaranteeing LLMs and unified search have zero visibility into turned-off features.
//! - **Taint Propagation:** Hits originating from untrusted external modules (e.g. `WebClipper`,
//!   `EmailGmail`) carry `untrusted_external = true` so calling chat sessions escalate to tainted mode.

use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    routing::get,
};
use milife_core::ModuleId;
use milife_crypto::HybridEnvelope;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use std::collections::HashSet;
use uuid::Uuid;

use crate::{AppState, parse_module_id};

const EMBED_DIM: usize = 256;

/// Single ranked search / RAG citation returned from an enabled module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub record_id: Uuid,
    pub module: ModuleId,
    pub entity_type: String,
    pub version: u64,
    pub title: String,
    pub snippet: String,
    pub score: f32,
    pub untrusted_external: bool,
}

/// Unified search / RAG query response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub query: String,
    pub searched_modules: Vec<ModuleId>,
    pub excluded_disabled_modules: Vec<ModuleId>,
    pub any_untrusted_hit: bool,
    pub hits: Vec<SearchHit>,
}

#[derive(Debug, Deserialize)]
struct SearchQueryParams {
    q: String,
    #[serde(default = "default_search_limit")]
    limit: usize,
    module: Option<String>,
}

const fn default_search_limit() -> usize {
    15
}

/// Mounts the unified search endpoint (`/api/v1/search`).
pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/search", get(search_handler))
}

async fn search_handler(
    State(state): State<AppState>,
    Query(params): Query<SearchQueryParams>,
) -> Result<Json<SearchResponse>, (StatusCode, String)> {
    let module_filter = match params
        .module
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(m) => Some(
            parse_module_id(m)
                .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("unknown module `{m}`")))?,
        ),
        None => None,
    };

    let response =
        search_enabled_records(&state, &params.q, module_filter, params.limit.clamp(1, 50))
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(response))
}

/// Performs hybrid keyword + hashed-trigram semantic vector search strictly across enabled modules.
///
/// Disabled modules are skipped BEFORE decryption so neither search nor RAG can ever read them.
pub async fn search_enabled_records(
    state: &AppState,
    query: &str,
    module_filter: Option<ModuleId>,
    limit: usize,
) -> anyhow::Result<SearchResponse> {
    let trimmed_query = query.trim();
    let (searched_modules, excluded_disabled_modules) =
        resolve_searchable_modules(state, module_filter).await;

    if trimmed_query.is_empty() || searched_modules.is_empty() {
        return Ok(SearchResponse {
            query: trimmed_query.to_string(),
            searched_modules,
            excluded_disabled_modules,
            any_untrusted_hit: false,
            hits: Vec::new(),
        });
    }

    let query_tokens = tokenize(trimmed_query);
    let query_vec = embed_text(trimmed_query);
    let mut hits = Vec::new();

    for &module in &searched_modules {
        let rows = sqlx::query(
            "SELECT record_id, entity_type, current_version, ciphertext_envelope
             FROM records_state
             WHERE module_id = ?1 AND deleted_at IS NULL AND ciphertext_envelope IS NOT NULL",
        )
        .bind(module.as_str())
        .fetch_all(&state.db)
        .await?;

        for row in rows {
            let id_str: String = row.try_get("record_id")?;
            let Ok(record_id) = Uuid::parse_str(&id_str) else {
                continue;
            };
            let entity_type: String = row.try_get("entity_type")?;
            let version =
                u64::try_from(row.try_get::<i64, _>("current_version")?.max(0)).unwrap_or(0);
            let cipher_json: String = row.try_get("ciphertext_envelope")?;

            let Ok(envelope) = serde_json::from_str::<HybridEnvelope>(&cipher_json) else {
                continue;
            };
            let aad = format!("{}:{record_id}:v{version}", module.as_str());
            let Ok(plaintext) = state.vault_keypair.open(&envelope, aad.as_bytes()) else {
                continue;
            };
            let Ok(payload) = serde_json::from_slice::<Value>(&plaintext) else {
                continue;
            };

            let (title, body) = extract_searchable_text(&payload);
            let combined = format!("{title}\n{body}");
            let score = hybrid_score(trimmed_query, &query_tokens, &query_vec, &title, &combined);

            if score >= 0.12 {
                let untrusted_external =
                    matches!(module, ModuleId::WebClipper | ModuleId::EmailGmail)
                        || payload
                            .get("untrusted_external")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);

                hits.push(SearchHit {
                    record_id,
                    module,
                    entity_type,
                    version,
                    title,
                    snippet: build_snippet(&body, trimmed_query, 240),
                    score,
                    untrusted_external,
                });
            }
        }
    }

    hits.sort_by(|a, b| b.score.total_cmp(&a.score));
    hits.truncate(limit);
    let any_untrusted_hit = hits.iter().any(|h| h.untrusted_external);

    Ok(SearchResponse {
        query: trimmed_query.to_string(),
        searched_modules,
        excluded_disabled_modules,
        any_untrusted_hit,
        hits,
    })
}

async fn resolve_searchable_modules(
    state: &AppState,
    module_filter: Option<ModuleId>,
) -> (Vec<ModuleId>, Vec<ModuleId>) {
    let flags = state.features.read().await;
    let searchable = [
        ModuleId::Notes,
        ModuleId::Diary,
        ModuleId::Calendar,
        ModuleId::TasksHabits,
        ModuleId::WebClipper,
        ModuleId::VoiceMemos,
        ModuleId::EmailGmail,
    ];
    let mut enabled = Vec::new();
    let mut disabled = Vec::new();
    for m in searchable {
        if let Some(only) = module_filter
            && m != only
        {
            continue;
        }
        if flags.is_enabled(m) {
            enabled.push(m);
        } else {
            disabled.push(m);
        }
    }
    (enabled, disabled)
}

fn extract_searchable_text(val: &Value) -> (String, String) {
    let title = val
        .get("title")
        .or_else(|| val.get("subject"))
        .or_else(|| val.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("Untitled")
        .to_string();

    let mut parts = Vec::new();
    for key in [
        "body_markdown",
        "sanitized_markdown",
        "description",
        "notes",
        "transcript",
        "motivation",
        "location",
        "mood",
    ] {
        if let Some(s) = val.get(key).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            parts.push(s.trim().to_string());
        }
    }
    if let Some(tags) = val.get("tags").and_then(Value::as_array) {
        let tag_str: Vec<&str> = tags.iter().filter_map(Value::as_str).collect();
        if !tag_str.is_empty() {
            parts.push(tag_str.join(" "));
        }
    }

    (title, parts.join("\n"))
}

#[allow(clippy::cast_precision_loss)]
fn hybrid_score(
    raw_query: &str,
    query_tokens: &HashSet<String>,
    query_vec: &[f32; EMBED_DIM],
    title: &str,
    combined: &str,
) -> f32 {
    let lower_q = raw_query.to_ascii_lowercase();
    let lower_title = title.to_ascii_lowercase();
    let lower_combined = combined.to_ascii_lowercase();

    let exact_bonus = if lower_title.contains(&lower_q) {
        0.55
    } else if lower_combined.contains(&lower_q) {
        0.35
    } else {
        0.0
    };

    let doc_tokens = tokenize(combined);
    let title_tokens = tokenize(title);
    let keyword_overlap = if query_tokens.is_empty() {
        0.0
    } else {
        let body_matches = query_tokens.intersection(&doc_tokens).count() as f32;
        let title_matches = query_tokens.intersection(&title_tokens).count() as f32;
        ((body_matches + title_matches * 0.75) / (query_tokens.len() as f32 * 1.75)).min(1.0)
    };

    let doc_vec = embed_text(combined);
    let semantic_cos = cosine_similarity(query_vec, &doc_vec).max(0.0);

    (exact_bonus + keyword_overlap * 0.55 + semantic_cos * 0.45).min(1.5)
}

fn tokenize(text: &str) -> HashSet<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|tok| tok.len() >= 2)
        .map(str::to_owned)
        .collect()
}

/// Deterministic, CPU-lightweight 256-dim hashed character-trigram + word embedding vector.
fn embed_text(text: &str) -> [f32; EMBED_DIM] {
    let mut vec = [0.0f32; EMBED_DIM];
    let lower = text.to_ascii_lowercase();

    for token in lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 2)
    {
        add_hashed_feature(&mut vec, token.as_bytes(), 2.0);
        let bytes = token.as_bytes();
        if bytes.len() >= 3 {
            for win in bytes.windows(3) {
                add_hashed_feature(&mut vec, win, 1.0);
            }
        }
    }

    let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in &mut vec {
            *x /= norm;
        }
    }
    vec
}

fn add_hashed_feature(vec: &mut [f32; EMBED_DIM], bytes: &[u8], weight: f32) {
    // FNV-1a 64-bit fast feature hashing
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let idx = usize::try_from(hash % (EMBED_DIM as u64)).unwrap_or(0);
    let sign = if (hash >> 8) & 1 == 0 { 1.0 } else { -1.0 };
    vec[idx] += sign * weight;
}

fn cosine_similarity(a: &[f32; EMBED_DIM], b: &[f32; EMBED_DIM]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

fn build_snippet(body: &str, query: &str, max_chars: usize) -> String {
    let clean = body.trim();
    if clean.chars().count() <= max_chars {
        return clean.to_string();
    }
    let lower = clean.to_ascii_lowercase();
    let lower_q = query.to_ascii_lowercase();
    if let Some(byte_pos) = lower.find(&lower_q) {
        let start_char = clean[..byte_pos].chars().count().saturating_sub(40);
        let excerpt: String = clean.chars().skip(start_char).take(max_chars).collect();
        return format!("…{excerpt}…");
    }
    let prefix: String = clean.chars().take(max_chars).collect();
    format!("{prefix}…")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_vector_scoring_ranks_related_content_higher() {
        let q = "tailscale encryption backup";
        let q_toks = tokenize(q);
        let q_vec = embed_text(q);

        let relevant = hybrid_score(
            q,
            &q_toks,
            &q_vec,
            "Tailscale Encrypted Backups",
            "Tailscale Encrypted Backups\nAutomated restic backups over Tailscale mesh.",
        );
        let unrelated = hybrid_score(
            q,
            &q_toks,
            &q_vec,
            "Grocery List",
            "Grocery List\nApples bananas coffee beans",
        );

        assert!(relevant > unrelated);
        assert!(relevant > 0.4);
        assert!(unrelated < 0.12);
    }
}
