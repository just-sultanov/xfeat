# ADR-0010: Third-party agents and subscriptions

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

XFeat orchestrates external coding-agent CLIs (Claude Code, Codex, OpenCode, Pi, Antigravity) that expose different integration levels. Parsing raw terminal output is fragile, so the worker needs a layered adapter approach: Agent Client Protocol (JSON-RPC 2.0 over stdio), native structured JSON CLI streams (`stream-json`), and raw PTY for CLIs without either, plus a local scoped MCP server as a reverse channel. Provider terms of service restrict server-side use of personal subscriptions, so LLM credential access must be policy-selectable per organization. The maturity of ACP adapters differs across CLIs, which is the main integration risk.

## Decision

`RuntimeAdapter` (ACP → `stream-json` → PTY) + local scoped MCP + single dictionary `agent_runtime_kind`; 3 modes of LLM access.

## Consequences

- Supported kinds use one vocabulary: `claude_code_cli`, `codex_cli`, `opencode_cli`, `pi_cli`, `antigravity_cli`, `acp_generic`, `mock_deterministic`.
- The local scoped MCP server runs for the duration of a run with a Run-Scoped JWT, strictly bound to the run's `fencing_token`, and exports tools such as `memory.search` (with `snapshot_system_time`), `memory.propose`, `task.create_subtask`, `task.delegate_to_team_agent`, `agent.catalog_search`, `ui.render_surface`, and `repository.*`.
- Three LLM access modes are governed by `organizations.policy_json`: Personal Local Node (`personal_local` only, credentials never leave the laptop), User-Scoped (`user_provider_credentials` on operator nodes only under `allow_user_scoped_llm = true`), and Corporate BYOK (`secrets` via `secret_proxy_bindings`).
- XFeat never receives, stores, decodes or routes Claude.ai subscription OAuth/session tokens; hosted or preinstalled distribution of the Claude Code binary is a release gate subject to Anthropic Commercial Terms.
- Differences in ACP adapter maturity and ToS constraints remain product and integration risks tracked by the policy switches.

## References

- Spec §0 "Key architectural decisions" summary table (Third-party agents and subscriptions)
- Spec §3.4 (worker ↔ external agent protocols), §6.3 (`RuntimeAdapter` protocol), §6.5 (A2UI), §8.3 (secret layers, `personal_local` trust model and personal subscriptions)
- Spec §12 (risks: provider ToS limits)
- Related ADRs: ADR-0009, ADR-0011, ADR-0012
