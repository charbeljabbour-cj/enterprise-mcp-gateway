"""Integration tests exercising McpGateway against the FastAPI synthetic ERP service."""

from __future__ import annotations

import httpx
import pytest

from enterprise_mcp_gateway.audit import AuditAndApprovalStore
from enterprise_mcp_gateway.auth import JwtVerifier, mint_dev_token
from enterprise_mcp_gateway.erp_client import ErpRestClient
from enterprise_mcp_gateway.gateway import GatewayDeniedError, McpGateway
from enterprise_mcp_gateway.mock_erp import create_mock_erp_app
from enterprise_mcp_gateway.rate_limit import TokenBucketRateLimiter
from enterprise_mcp_gateway.schemas import AuditDecision, Role

SECRET = "integration-test-jwt-secret-minimum-32-chars"


def _build_gateway(
    *, rate_capacity: int = 20
) -> tuple[McpGateway, ErpRestClient, AuditAndApprovalStore]:
    app = create_mock_erp_app()
    erp_client = ErpRestClient(transport=httpx.ASGITransport(app=app))
    store = AuditAndApprovalStore(":memory:")
    gateway = McpGateway(
        verifier=JwtVerifier(secret_or_public_key=SECRET),
        erp_client=erp_client,
        store=store,
        rate_limiter=TokenBucketRateLimiter(capacity=rate_capacity, window_seconds=60.0),
    )
    return gateway, erp_client, store


async def test_unauthorized_calls_are_blocked_and_audited() -> None:
    gateway, erp, store = _build_gateway()
    try:
        viewer_token = mint_dev_token(
            secret=SECRET, subject="viewer-01", roles=[Role.VIEWER], scopes=["mcp:read"]
        )

        # 1. Invalid token is blocked and audited.
        with pytest.raises(GatewayDeniedError) as auth_err:
            await gateway.invoke_tool("erp_list_customers", bearer_token="not-a-jwt", arguments={})
        assert auth_err.value.decision == AuditDecision.DENIED_AUTH

        # 2. Viewer can read customers.
        customers = await gateway.invoke_tool(
            "erp_list_customers", bearer_token=viewer_token, arguments={"region": "EMEA"}
        )
        assert customers["count"] == 1
        assert customers["customers"][0]["customer_id"] == "CUST-1001"

        # 3. Viewer is blocked from creating a quote, and denial is recorded in audit log.
        with pytest.raises(GatewayDeniedError) as rbac_err:
            await gateway.invoke_tool(
                "erp_create_quote",
                bearer_token=viewer_token,
                arguments={
                    "customer_id": "CUST-1001",
                    "currency": "USD",
                    "amount": 5000.0,
                    "summary": "Unauthorized write from viewer@example.org",
                },
            )
        assert rbac_err.value.decision == AuditDecision.DENIED_POLICY

        records = store.list_audit_records()
        assert [r.decision for r in records] == [
            AuditDecision.DENIED_AUTH,
            AuditDecision.ALLOWED,
            AuditDecision.DENIED_POLICY,
        ]
        # Verify PII in blocked call arguments was scrubbed before persistence.
        assert "viewer@example.org" not in records[2].scrubbed_arguments["summary"]
        assert "[REDACTED_EMAIL]" in records[2].scrubbed_arguments["summary"]
    finally:
        await erp.aclose()
        store.close()


async def test_two_step_write_approval_separation_of_duties_and_payload_binding() -> None:
    gateway, erp, store = _build_gateway()
    try:
        operator_token = mint_dev_token(
            secret=SECRET,
            subject="operator-01",
            roles=[Role.OPERATOR, Role.APPROVER],
            scopes=["mcp:read", "mcp:write", "mcp:approve"],
        )
        approver_token = mint_dev_token(
            secret=SECRET,
            subject="manager-02",
            roles=[Role.APPROVER],
            scopes=["mcp:read", "mcp:approve"],
        )
        quote_args = {
            "customer_id": "CUST-1001",
            "currency": "USD",
            "amount": 12500.0,
            "summary": "Industrial valve overhaul kit",
        }

        # Step 1: Write without approval_id stages a pending approval ticket.
        with pytest.raises(GatewayDeniedError) as staged:
            await gateway.invoke_tool(
                "erp_create_quote", bearer_token=operator_token, arguments=quote_args
            )
        assert staged.value.decision == AuditDecision.DENIED_APPROVAL_REQUIRED
        approval_id = staged.value.approval_id
        assert approval_id is not None

        # Step 2: Separation of duties blocks self-approval by operator-01.
        with pytest.raises(GatewayDeniedError) as self_approve:
            await gateway.invoke_tool(
                "erp_approve_write",
                bearer_token=operator_token,
                arguments={"approval_id": approval_id, "notes": "Trying self-approval"},
            )
        assert self_approve.value.decision == AuditDecision.DENIED_POLICY

        # Step 3: Distinct approver approves the staged ticket.
        approved = await gateway.invoke_tool(
            "erp_approve_write",
            bearer_token=approver_token,
            arguments={"approval_id": approval_id, "notes": "Approved for Q4 shipment."},
        )
        assert approved["approval"]["status"] == "approved"

        # Step 4: Tampering with amount after approval is rejected by payload hash binding.
        with pytest.raises(GatewayDeniedError) as tampered:
            await gateway.invoke_tool(
                "erp_create_quote",
                bearer_token=operator_token,
                arguments={**quote_args, "amount": 99000.0, "approval_id": approval_id},
            )
        assert tampered.value.decision == AuditDecision.DENIED_APPROVAL_REQUIRED

        # Step 5: Exact approved arguments execute against upstream ERP and consume the ticket.
        created = await gateway.invoke_tool(
            "erp_create_quote",
            bearer_token=operator_token,
            arguments={**quote_args, "approval_id": approval_id},
        )
        assert created["quote"]["customer_id"] == "CUST-1001"
        assert created["quote"]["amount"] == 12500.0

        # Step 6: Replaying an already-consumed approval ticket is blocked.
        with pytest.raises(GatewayDeniedError) as replay:
            await gateway.invoke_tool(
                "erp_create_quote",
                bearer_token=operator_token,
                arguments={**quote_args, "approval_id": approval_id},
            )
        assert replay.value.decision == AuditDecision.DENIED_APPROVAL_REQUIRED

        valid, errors = store.verify_chain()
        assert valid is True
        assert errors == []
    finally:
        await erp.aclose()
        store.close()


async def test_rate_limit_blocks_excess_calls_and_records_audit() -> None:
    gateway, erp, store = _build_gateway(rate_capacity=2)
    try:
        token = mint_dev_token(
            secret=SECRET, subject="burst-user", roles=[Role.VIEWER], scopes=["mcp:read"]
        )
        await gateway.invoke_tool("erp_list_quotes", bearer_token=token, arguments={})
        await gateway.invoke_tool("erp_list_quotes", bearer_token=token, arguments={})
        with pytest.raises(GatewayDeniedError) as exc:
            await gateway.invoke_tool("erp_list_quotes", bearer_token=token, arguments={})
        assert exc.value.decision == AuditDecision.DENIED_RATE_LIMIT
        assert store.list_audit_records()[-1].decision == AuditDecision.DENIED_RATE_LIMIT
    finally:
        await erp.aclose()
        store.close()
