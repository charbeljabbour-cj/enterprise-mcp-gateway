"""Tests verifying FastMCP tool registration and execution wired through McpGateway."""

from __future__ import annotations

import json

import httpx

from enterprise_mcp_gateway.audit import AuditAndApprovalStore
from enterprise_mcp_gateway.auth import JwtVerifier, mint_dev_token
from enterprise_mcp_gateway.erp_client import ErpRestClient
from enterprise_mcp_gateway.gateway import McpGateway
from enterprise_mcp_gateway.mock_erp import create_mock_erp_app
from enterprise_mcp_gateway.schemas import Role
from enterprise_mcp_gateway.server import create_mcp_server

SECRET = "fastmcp-server-test-secret-32-chars-minimum"


async def test_fastmcp_exposes_all_controlled_tools_and_executes_read_call() -> None:
    app = create_mock_erp_app()
    erp = ErpRestClient(transport=httpx.ASGITransport(app=app))
    store = AuditAndApprovalStore(":memory:")
    gateway = McpGateway(
        verifier=JwtVerifier(secret_or_public_key=SECRET),
        erp_client=erp,
        store=store,
    )
    mcp = create_mcp_server(gateway)

    try:
        tools = await mcp.list_tools()
        names = {tool.name for tool in tools}
        assert {
            "erp_list_customers",
            "erp_get_customer",
            "erp_list_quotes",
            "erp_get_order",
            "erp_create_quote",
            "erp_update_order_status",
            "erp_approve_write",
            "gateway_audit_summary",
        }.issubset(names)

        token = mint_dev_token(
            secret=SECRET, subject="mcp-agent-01", roles=[Role.VIEWER], scopes=["mcp:read"]
        )
        raw_result = await mcp.call_tool(
            "erp_get_order", {"bearer_token": token, "order_id": "ORD-9001"}
        )
        content_blocks = raw_result[0] if isinstance(raw_result, tuple) else raw_result
        text_payload = getattr(content_blocks[0], "text", "")
        parsed = json.loads(text_payload)
        assert parsed["order"]["order_id"] == "ORD-9001"
        assert parsed["order"]["status"] == "confirmed"
    finally:
        await erp.aclose()
        store.close()
