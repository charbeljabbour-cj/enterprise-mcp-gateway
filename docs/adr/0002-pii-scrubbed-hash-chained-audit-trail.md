# ADR 0002: PII-Scrubbed, Hash-Chained Immutable Audit Trail

## Status

Accepted

## Context

Enterprise MCP gateways sit at the boundary between LLM prompts and systems of record. Security teams need complete visibility into both allowed calls and blocked authorization/rate-limit attempts, yet raw tool arguments frequently include customer emails, phone numbers, IBANs, or bearer tokens that must never persist verbatim in audit logs or telemetry sinks.

## Decision

1. Pass every tool argument dictionary and error reason through `pii.scrub_value()` before persisting to SQLite audit storage, redacting emails, phone numbers, IBANs, Bearer tokens, and sensitive keys (`authorization`, `token`, `contact_email`, `secret`, etc.).
2. Record every gateway outcome (`allowed`, `denied_auth`, `denied_policy`, `denied_approval_required`, `denied_rate_limit`, `denied_validation`, `error`) together with OpenTelemetry `trace_id` and latency.
3. Link every audit record via `event_hash = sha256(canonical_json(record + prev_hash))` and provide `verify_chain()` plus `mcp-gateway verify-audit` to detect tampering or row deletions.

## Consequences

- Blocked unauthorized attempts leave permanent, tamper-evident forensic evidence without leaking PII into log pipelines.
- Security audits can verify chain integrity offline in CI or production incident response.
