# Privacy, Feature Toggles & Permissions

## Turning Features Off Without Losing Data

In **Settings → Feature Modules**, you can enable or disable any module (`calendar`, `notes`, `diary`, `tasks_habits`, `web_clipper`, `voice_memos`, `files`, `media`, `email_gmail`, `backups`, `vuln_monitor`).

When a module is **OFF**:
- All previously saved notes, diary entries, files, emails, and version snapshots stay **safely encrypted on disk**.
- Module APIs return `403 ModuleDisabled`.
- **LLMs have zero access:** the module's tools are stripped from `/api/v1/llm/tools` and MCP `tools/list`, direct tool calls are denied by `PolicyEngine`, and unified RAG/search excludes the module's records before prompt assembly.

## Per-Session LLM Controls

Every chat session exposes two orthogonal controls:

1. **Permission Slider:**
   - `Read Only` — Non-sensitive reads in enabled modules only.
   - `Stage Drafts` — Read + draft proposals without committing changes.
   - `Reversible Writes` — Single-item auto-versioned writes (still protected by soft-delete + rollback).
2. **Require Confirmation for EVERY LLM Tool Call:**
   - When toggled ON, **every single tool call** (including simple reads) pauses and displays a confirmation card with the exact tool name and arguments before running.

## Always-Confirmed High-Risk Actions & Taint Tracking

Even when the confirm-all toggle is off, MiLife **always** requires human approval for:
- External egress (sending Gmail, calendar invites, external HTTP fetches)
- Destructive actions (permanent delete, trash purge, editing historical diary records)
- Sensitive reads (locked vaults / private journals)
- Security & admin changes (changing permissions, providers, feature flags, devices)
- Heavy compute jobs (batch video transcode, full RAG re-indexing)
- Bulk writes exceeding the session threshold (default: 3 items)
- **Tainted sessions:** Once untrusted external data (an email, clipped webpage, PDF, or OCR text) enters a session, *every* write or egress action requires confirmation.
