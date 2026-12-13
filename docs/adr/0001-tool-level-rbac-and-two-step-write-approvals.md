# ADR 0001: Tool-Level RBAC and Payload-Bound Two-Step Write Approvals

## Status

Accepted

## Context

Connecting AI agents directly to enterprise ERP or CRM APIs with a shared service principal creates an over-privileged blast radius: any prompt injection or hallucinated tool argument can create commercial quotes or alter active sales orders without caller-level authorization or human sign-off.

## Decision

1. Require an OAuth2/OIDC JWT on every MCP tool invocation, validated strictly for signature, `iss`, `aud`, `exp`, `iat`, `jti`, `tid` (tenant), `roles`, and `scp` (scopes).
2. Enforce a default-deny `PolicyEngine` mapping every exposed MCP tool to required roles, required OAuth scope, and whether a two-step write approval is mandatory.
3. For write tools (`erp_create_quote`, `erp_update_order_status`):
   - Invoking without `approval_id` stages a `PendingApproval` ticket bound to `SHA-256(tool_name + canonical_arguments)` and returns `DENIED_APPROVAL_REQUIRED` with the ticket ID.
   - Approval (`erp_approve_write`) requires a distinct caller (`approver_subject != requested_by`) in the same tenant with `approver` or `admin` role and `mcp:approve` scope (separation of duties).
   - Executing the write with `approval_id` recomputes the payload SHA-256 hash and consumes the ticket atomically, preventing post-approval parameter tampering or ticket replay.

## Consequences

- Read-only agents (`viewer` + `mcp:read`) can inspect CRM/ERP state safely while write tools fail closed before touching upstream APIs.
- Mutating operations always carry both requester attribution and independent approver attribution.
