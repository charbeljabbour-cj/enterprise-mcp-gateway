"""FastMCP server wiring controlled ERP read, write, approval, and audit tools to McpGateway."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from enterprise_mcp_gateway.gateway import McpGateway


def create_mcp_server(gateway: McpGateway) -> FastMCP:
    """Create a FastMCP instance exposing policy-enforced enterprise ERP/CRM tools."""
    mcp = FastMCP("enterprise-mcp-gateway")

    @mcp.tool()
    async def erp_list_customers(
        bearer_token: str, region: str | None = None, limit: int = 20
    ) -> dict[str, Any]:
        """List B2B CRM customers (requires viewer+ role and mcp:read scope)."""
        return await gateway.invoke_tool(
            "erp_list_customers",
            bearer_token=bearer_token,
            arguments={"region": region, "limit": limit},
        )

    @mcp.tool()
    async def erp_get_customer(bearer_token: str, customer_id: str) -> dict[str, Any]:
        """Retrieve a single customer record by customer_id (requires mcp:read)."""
        return await gateway.invoke_tool(
            "erp_get_customer",
            bearer_token=bearer_token,
            arguments={"customer_id": customer_id},
        )

    @mcp.tool()
    async def erp_list_quotes(bearer_token: str, customer_id: str | None = None) -> dict[str, Any]:
        """List commercial quotes, optionally filtered by customer_id (requires mcp:read)."""
        return await gateway.invoke_tool(
            "erp_list_quotes",
            bearer_token=bearer_token,
            arguments={"customer_id": customer_id},
        )

    @mcp.tool()
    async def erp_get_order(bearer_token: str, order_id: str) -> dict[str, Any]:
        """Retrieve an ERP sales order by order_id (requires mcp:read)."""
        return await gateway.invoke_tool(
            "erp_get_order",
            bearer_token=bearer_token,
            arguments={"order_id": order_id},
        )

    @mcp.tool()
    async def erp_create_quote(
        bearer_token: str,
        customer_id: str,
        currency: str,
        amount: float,
        summary: str,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        """Create a draft ERP quote (two-step approval; requires operator+ and mcp:write)."""
        return await gateway.invoke_tool(
            "erp_create_quote",
            bearer_token=bearer_token,
            arguments={
                "customer_id": customer_id,
                "currency": currency,
                "amount": amount,
                "summary": summary,
                "approval_id": approval_id,
            },
        )

    @mcp.tool()
    async def erp_update_order_status(
        bearer_token: str,
        order_id: str,
        new_status: str,
        reason: str,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        """Update an ERP order status (two-step approval; requires operator+ and mcp:write)."""
        return await gateway.invoke_tool(
            "erp_update_order_status",
            bearer_token=bearer_token,
            arguments={
                "order_id": order_id,
                "new_status": new_status,
                "reason": reason,
                "approval_id": approval_id,
            },
        )

    @mcp.tool()
    async def erp_approve_write(
        bearer_token: str, approval_id: str, notes: str = ""
    ) -> dict[str, Any]:
        """Approve a staged write request (requires approver/admin role and mcp:approve)."""
        return await gateway.invoke_tool(
            "erp_approve_write",
            bearer_token=bearer_token,
            arguments={"approval_id": approval_id, "notes": notes},
        )

    @mcp.tool()
    async def gateway_audit_summary(bearer_token: str) -> dict[str, Any]:
        """Inspect and verify hash-chained gateway audit logs (requires admin and mcp:audit)."""
        return await gateway.invoke_tool(
            "gateway_audit_summary",
            bearer_token=bearer_token,
            arguments={},
        )

    return mcp
