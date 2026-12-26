//! Model Context Protocol (MCP) JSON-RPC 2.0 endpoint (`/api/v1/mcp`).
//!
//! Routes external MCP clients over Tailscale through the EXACT same `FeatureFlags`
//! hard module isolation and `PolicyEngine` confirmation gates as the Unified Chat entrypoint.

use axum::{Json, Router, extract::State, routing::post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    AppState,
    chat::{ChatSessionView, ToolGateOutcome, evaluate_and_execute_tool, load_session},
};

/// Mounts the MCP JSON-RPC 2.0 endpoint at `POST /api/v1/mcp`.
pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/mcp", post(mcp_rpc_handler))
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

async fn mcp_rpc_handler(
    State(state): State<AppState>,
    Json(req): Json<JsonRpcRequest>,
) -> Json<JsonRpcResponse> {
    if req.jsonrpc != "2.0" {
        return Json(err_resp(req.id, -32600, "jsonrpc must be \"2.0\""));
    }

    match req.method.as_str() {
        "initialize" => Json(ok_resp(
            req.id,
            json!({
                "protocolVersion": "2024-11-05",
                "serverInfo": {
                    "name": "milife-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "capabilities": {
                    "tools": {}
                }
            }),
        )),
        "tools/list" => {
            let flags = state.features.read().await;
            let visible = state.tool_registry.visible_tools(&flags);
            let tools: Vec<Value> = visible
                .into_iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "annotations": {
                            "module": t.module,
                            "riskTier": t.risk_tier,
                            "taintsSessionOnRead": t.taints_session_on_read
                        },
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": true
                        }
                    })
                })
                .collect();
            Json(ok_resp(req.id, json!({ "tools": tools })))
        }
        "tools/call" => handle_mcp_tool_call(&state, req.id, &req.params).await,
        other => Json(err_resp(
            req.id,
            -32601,
            format!("method `{other}` not supported"),
        )),
    }
}

async fn handle_mcp_tool_call(
    state: &AppState,
    id: Option<Value>,
    params: &Value,
) -> Json<JsonRpcResponse> {
    let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
        return Json(err_resp(id, -32602, "missing params.name"));
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let mut session = if let Some(sid) = params
        .get("session_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        match load_session(state, sid).await {
            Ok(s) => s,
            Err((_, msg)) => return Json(err_resp(id, -32004, msg)),
        }
    } else {
        let policy = state.default_llm_policy.read().await.clone();
        ChatSessionView {
            session_id: policy.session_id,
            title: "MCP Ephemeral".into(),
            permission_level: policy.permission_level,
            require_confirmation_for_all_tools: policy.require_confirmation_for_all_tools,
            tainted: policy.tainted,
            bulk_threshold: policy.bulk_threshold,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    };

    match evaluate_and_execute_tool(state, &mut session, tool_name, &args, 1, None).await {
        Ok(ToolGateOutcome::Executed {
            result,
            tainted_session,
        }) => Json(ok_resp(
            id,
            json!({
                "content": [{ "type": "text", "text": result.to_string() }],
                "isError": false,
                "taintedSession": tainted_session
            }),
        )),
        Ok(ToolGateOutcome::PendingConfirmation { card }) => Json(ok_resp(
            id,
            json!({
                "content": [{
                    "type": "text",
                    "text": format!("Confirmation required before executing `{}`: {}", card.tool_name, card.reason)
                }],
                "isError": true,
                "confirmationRequired": card
            }),
        )),
        Ok(ToolGateOutcome::Denied { reason }) => Json(err_resp(id, -32003, reason)),
        Err((_, msg)) => Json(err_resp(id, -32000, msg)),
    }
}

fn ok_resp(id: Option<Value>, result: Value) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: Some(result),
        error: None,
    }
}

fn err_resp(id: Option<Value>, code: i32, message: impl Into<String>) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(JsonRpcError {
            code,
            message: message.into(),
        }),
    }
}
