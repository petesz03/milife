# Adding a New Module

MiLife is built so personal tools can be added cleanly over time without rewriting encryption, sync, or LLM permission enforcement.

## Checklist for Every New Module

1. **Register a `ModuleId`:** Add a variant to `ModuleId` in `crates/milife-core/src/lib.rs`, along with `all()`, `as_str()`, and `display_name()`.
2. **Gate Routes by `FeatureFlags`:** Mount HTTP routes behind the module feature-flag check so disabled modules return `403 ModuleDisabled` while preserving stored rows/blobs.
3. **Encrypt All Payloads:** Seal payloads with `HybridKeypair::seal` using record-scoped AAD (`<module>:<record_id>:v<version>`).
4. **Emit Delta-Sync & Version Snapshots:** Every write must:
   - Append a pre-mutation snapshot to `record_versions`
   - Support soft-delete via `deleted_at` tombstones
   - Emit a monotonic `change_seq` record in `sync_log`
5. **Declare Static LLM/MCP Tools:** Register `ToolDefinition` entries in `milife-llm` with explicit `RiskTier` and `taints_session_on_read` metadata.
6. **Add Isolation & Policy Tests:** Verify in CI that toggling the module OFF hides its tools from `/api/v1/llm/tools`, causes `PolicyEngine::evaluate` to return `Deny`, and excludes its data from unified search/RAG.
