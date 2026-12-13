"""Central MCP Gateway enforcing JWT auth, rate limits, RBAC, write approvals, and auditing."""

from __future__ import annotations

import time
from typing import Any

from pydantic import ValidationError

from enterprise_mcp_gateway.audit import AuditAndApprovalStore
from enterprise_mcp_gateway.auth import AuthenticationError, JwtVerifier
from enterprise_mcp_gateway.erp_client import ErpRestClient
from enterprise_mcp_gateway.policy import PolicyEngine
from enterprise_mcp_gateway.rate_limit import TokenBucketRateLimiter
from enterprise_mcp_gateway.schemas import (
    AuditDecision,
    AuthContext,
    CreateQuoteInput,
    UpdateOrderStatusInput,
)
from enterprise_mcp_gateway.telemetry import (
    TelemetryRuntime,
    build_telemetry,
    current_trace_id,
    traced_span,
)


class GatewayDeniedError(PermissionError):
    """Raised when an MCP tool call is blocked by auth, RBAC, rate limit, or approval policy."""

    def __init__(self, decision: AuditDecision, message: str, *, approval_id: str | None = None):
        super().__init__(message)
        self.decision = decision
        self.approval_id = approval_id


class McpGateway:
    """Policy-enforcing gateway orchestrating all MCP tool calls to upstream ERP services."""

    def __init__(
        self,
        *,
        verifier: JwtVerifier,
        erp_client: ErpRestClient,
        store: AuditAndApprovalStore,
        policy_engine: PolicyEngine | None = None,
        rate_limiter: TokenBucketRateLimiter | None = None,
        telemetry: TelemetryRuntime | None = None,
    ) -> None:
        self._verifier = verifier
        self._erp = erp_client
        self._store = store
        self._policy = policy_engine or PolicyEngine()
        self._limiter = rate_limiter or TokenBucketRateLimiter()
        self._telemetry = telemetry or build_telemetry()

    @property
    def store(self) -> AuditAndApprovalStore:
        return self._store

    @property
    def telemetry(self) -> TelemetryRuntime:
        return self._telemetry

    async def invoke_tool(
        self,
        tool_name: str,
        *,
        bearer_token: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        """Authenticate, authorize, rate-limit, execute, and immutably audit a single tool call."""
        started = time.perf_counter()
        tracer = self._telemetry.tracer

        with traced_span(tracer, "mcp.gateway.invoke", {"mcp.tool": tool_name}) as root_span:
            trace_id = current_trace_id(root_span)

            # 1. Verify OAuth2 / OIDC JWT.
            try:
                with traced_span(tracer, "mcp.auth.verify"):
                    auth = self._verifier.verify_bearer(bearer_token)
            except AuthenticationError as exc:
                latency = (time.perf_counter() - started) * 1000.0
                self._store.append_audit(
                    tool_name=tool_name,
                    caller_subject="anonymous",
                    tenant_id="unknown",
                    caller_roles=[],
                    decision=AuditDecision.DENIED_AUTH,
                    reason=str(exc),
                    raw_arguments=arguments,
                    trace_id=trace_id,
                    latency_ms=latency,
                )
                root_span.set_attribute("mcp.decision", AuditDecision.DENIED_AUTH.value)
                raise GatewayDeniedError(AuditDecision.DENIED_AUTH, str(exc)) from None

            root_span.set_attribute("auth.subject", auth.subject)
            root_span.set_attribute("auth.tenant_id", auth.tenant_id)
            roles_list = [r.value for r in auth.roles]

            # 2. Enforce per-caller + per-tool rate limit.
            rate_result = self._limiter.check(f"{auth.tenant_id}:{auth.subject}:{tool_name}")
            root_span.set_attribute("rate_limit.remaining", rate_result.remaining)
            if not rate_result.allowed:
                msg = (
                    f"Rate limit exceeded for '{tool_name}'. "
                    f"Retry after {rate_result.retry_after_seconds}s."
                )
                self._audit(
                    tool_name=tool_name,
                    auth=auth,
                    roles=roles_list,
                    decision=AuditDecision.DENIED_RATE_LIMIT,
                    reason=msg,
                    arguments=arguments,
                    trace_id=trace_id,
                    started=started,
                )
                root_span.set_attribute("mcp.decision", AuditDecision.DENIED_RATE_LIMIT.value)
                raise GatewayDeniedError(AuditDecision.DENIED_RATE_LIMIT, msg)

            # 3. Evaluate tool-level RBAC + OAuth scope policy.
            with traced_span(tracer, "mcp.policy.evaluate"):
                verdict = self._policy.evaluate(auth, tool_name)
            if not verdict.allowed:
                self._audit(
                    tool_name=tool_name,
                    auth=auth,
                    roles=roles_list,
                    decision=AuditDecision.DENIED_POLICY,
                    reason=verdict.reason,
                    arguments=arguments,
                    trace_id=trace_id,
                    started=started,
                )
                root_span.set_attribute("mcp.decision", AuditDecision.DENIED_POLICY.value)
                raise GatewayDeniedError(AuditDecision.DENIED_POLICY, verdict.reason)

            # 4. Dispatch validated tool handler (including two-step approval gate for writes).
            try:
                result = await self._dispatch(
                    tool_name=tool_name,
                    auth=auth,
                    roles_list=roles_list,
                    arguments=arguments,
                    requires_approval=verdict.requires_approval,
                    trace_id=trace_id,
                    started=started,
                )
            except ValidationError as exc:
                msg = f"Input validation failed: {exc.errors()[0]['msg']}"
                self._audit(
                    tool_name=tool_name,
                    auth=auth,
                    roles=roles_list,
                    decision=AuditDecision.DENIED_VALIDATION,
                    reason=msg,
                    arguments=arguments,
                    trace_id=trace_id,
                    started=started,
                )
                root_span.set_attribute("mcp.decision", AuditDecision.DENIED_VALIDATION.value)
                raise GatewayDeniedError(AuditDecision.DENIED_VALIDATION, msg) from None
            except GatewayDeniedError:
                raise
            except Exception as exc:
                self._audit(
                    tool_name=tool_name,
                    auth=auth,
                    roles=roles_list,
                    decision=AuditDecision.ERROR,
                    reason=str(exc),
                    arguments=arguments,
                    trace_id=trace_id,
                    started=started,
                )
                root_span.set_attribute("mcp.decision", AuditDecision.ERROR.value)
                raise

            self._audit(
                tool_name=tool_name,
                auth=auth,
                roles=roles_list,
                decision=AuditDecision.ALLOWED,
                reason="Executed successfully.",
                arguments=arguments,
                trace_id=trace_id,
                started=started,
            )
            root_span.set_attribute("mcp.decision", AuditDecision.ALLOWED.value)
            return result

    async def _dispatch(
        self,
        *,
        tool_name: str,
        auth: AuthContext,
        roles_list: list[str],
        arguments: dict[str, Any],
        requires_approval: bool,
        trace_id: str,
        started: float,
    ) -> dict[str, Any]:
        tracer = self._telemetry.tracer

        if tool_name == "erp_list_customers":
            region = arguments.get("region")
            limit = int(arguments.get("limit", 20))
            with traced_span(tracer, "mcp.upstream.request", {"erp.resource": "customers"}):
                customers = await self._erp.list_customers(region=region, limit=limit)
            return {"customers": [c.model_dump() for c in customers], "count": len(customers)}

        if tool_name == "erp_get_customer":
            customer_id = str(arguments["customer_id"])
            with traced_span(tracer, "mcp.upstream.request", {"erp.resource": "customer"}):
                customer = await self._erp.get_customer(customer_id)
            return {"customer": customer.model_dump()}

        if tool_name == "erp_list_quotes":
            raw_cid = arguments.get("customer_id")
            filter_customer_id = str(raw_cid) if raw_cid is not None else None
            with traced_span(tracer, "mcp.upstream.request", {"erp.resource": "quotes"}):
                quotes = await self._erp.list_quotes(customer_id=filter_customer_id)
            return {"quotes": [q.model_dump() for q in quotes], "count": len(quotes)}

        if tool_name == "erp_get_order":
            order_id = str(arguments["order_id"])
            with traced_span(tracer, "mcp.upstream.request", {"erp.resource": "order"}):
                order = await self._erp.get_order(order_id)
            return {"order": order.model_dump()}

        if tool_name == "erp_create_quote":
            parsed_quote = CreateQuoteInput.model_validate(arguments)
            payload_for_hash = parsed_quote.model_dump(exclude={"approval_id"})
            self._enforce_write_approval(
                tool_name=tool_name,
                auth=auth,
                roles_list=roles_list,
                approval_id=parsed_quote.approval_id,
                payload_for_hash=payload_for_hash,
                requires_approval=requires_approval,
                trace_id=trace_id,
                started=started,
            )
            with traced_span(tracer, "mcp.upstream.request", {"erp.resource": "quote_write"}):
                quote = await self._erp.create_quote(
                    customer_id=parsed_quote.customer_id,
                    currency=parsed_quote.currency,
                    amount=parsed_quote.amount,
                    summary=parsed_quote.summary,
                    created_by=auth.subject,
                )
            return {"quote": quote.model_dump(), "approval_id": parsed_quote.approval_id}

        if tool_name == "erp_update_order_status":
            parsed_order = UpdateOrderStatusInput.model_validate(arguments)
            payload_for_hash = parsed_order.model_dump(exclude={"approval_id"})
            self._enforce_write_approval(
                tool_name=tool_name,
                auth=auth,
                roles_list=roles_list,
                approval_id=parsed_order.approval_id,
                payload_for_hash=payload_for_hash,
                requires_approval=requires_approval,
                trace_id=trace_id,
                started=started,
            )
            with traced_span(tracer, "mcp.upstream.request", {"erp.resource": "order_write"}):
                order = await self._erp.update_order_status(
                    order_id=parsed_order.order_id,
                    new_status=parsed_order.new_status,
                    reason=parsed_order.reason,
                )
            return {"order": order.model_dump(), "approval_id": parsed_order.approval_id}

        if tool_name == "erp_approve_write":
            approval_id = str(arguments["approval_id"])
            notes = str(arguments.get("notes", ""))
            try:
                ticket = self._store.approve_ticket(
                    approval_id,
                    approver_subject=auth.subject,
                    tenant_id=auth.tenant_id,
                    notes=notes,
                )
            except (KeyError, PermissionError, ValueError) as exc:
                self._audit(
                    tool_name=tool_name,
                    auth=auth,
                    roles=roles_list,
                    decision=AuditDecision.DENIED_POLICY,
                    reason=str(exc),
                    arguments=arguments,
                    trace_id=trace_id,
                    started=started,
                )
                raise GatewayDeniedError(AuditDecision.DENIED_POLICY, str(exc)) from None
            return {"approval": ticket.model_dump()}

        if tool_name == "gateway_audit_summary":
            valid, errors = self._store.verify_chain()
            records = self._store.list_audit_records()
            return {
                "audit_chain_valid": valid,
                "audit_errors": errors,
                "record_count": len(records),
                "recent": [r.model_dump() for r in records[-10:]],
            }

        raise GatewayDeniedError(AuditDecision.DENIED_POLICY, f"Unsupported tool '{tool_name}'.")

    def _enforce_write_approval(
        self,
        *,
        tool_name: str,
        auth: AuthContext,
        roles_list: list[str],
        approval_id: str | None,
        payload_for_hash: dict[str, Any],
        requires_approval: bool,
        trace_id: str,
        started: float,
    ) -> None:
        if not requires_approval:
            return
        if not approval_id:
            ticket = self._store.create_approval_ticket(
                tool_name=tool_name,
                requested_by=auth.subject,
                tenant_id=auth.tenant_id,
                payload_for_hash=payload_for_hash,
            )
            msg = (
                f"Approval required before executing '{tool_name}'. "
                f"Created pending ticket '{ticket.approval_id}'."
            )
            self._audit(
                tool_name=tool_name,
                auth=auth,
                roles=roles_list,
                decision=AuditDecision.DENIED_APPROVAL_REQUIRED,
                reason=msg,
                arguments=payload_for_hash,
                trace_id=trace_id,
                started=started,
            )
            raise GatewayDeniedError(
                AuditDecision.DENIED_APPROVAL_REQUIRED,
                msg,
                approval_id=ticket.approval_id,
            )

        try:
            self._store.consume_approved_ticket(
                approval_id,
                tool_name=tool_name,
                tenant_id=auth.tenant_id,
                payload_for_hash=payload_for_hash,
            )
        except PermissionError as exc:
            self._audit(
                tool_name=tool_name,
                auth=auth,
                roles=roles_list,
                decision=AuditDecision.DENIED_APPROVAL_REQUIRED,
                reason=str(exc),
                arguments={**payload_for_hash, "approval_id": approval_id},
                trace_id=trace_id,
                started=started,
            )
            raise GatewayDeniedError(
                AuditDecision.DENIED_APPROVAL_REQUIRED,
                str(exc),
                approval_id=approval_id,
            ) from None

    def _audit(
        self,
        *,
        tool_name: str,
        auth: AuthContext,
        roles: list[str],
        decision: AuditDecision,
        reason: str,
        arguments: dict[str, Any],
        trace_id: str,
        started: float,
    ) -> None:
        self._store.append_audit(
            tool_name=tool_name,
            caller_subject=auth.subject,
            tenant_id=auth.tenant_id,
            caller_roles=roles,
            decision=decision,
            reason=reason,
            raw_arguments=arguments,
            trace_id=trace_id,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )
