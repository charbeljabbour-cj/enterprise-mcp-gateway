"""CLI for running an offline security demo, verifying audit chains, or serving MCP/mock ERP."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

import httpx
import uvicorn

from enterprise_mcp_gateway.audit import AuditAndApprovalStore
from enterprise_mcp_gateway.auth import JwtVerifier, mint_dev_token
from enterprise_mcp_gateway.erp_client import ErpRestClient
from enterprise_mcp_gateway.gateway import GatewayDeniedError, McpGateway
from enterprise_mcp_gateway.mock_erp import create_mock_erp_app
from enterprise_mcp_gateway.schemas import Role
from enterprise_mcp_gateway.server import create_mcp_server


async def _run_demo_check(db_path: str) -> int:
    secret = "local-demo-signing-secret-at-least-32-bytes"
    verifier = JwtVerifier(secret_or_public_key=secret)
    app = create_mock_erp_app()
    erp_client = ErpRestClient(transport=httpx.ASGITransport(app=app))
    store = AuditAndApprovalStore(db_path)
    gateway = McpGateway(verifier=verifier, erp_client=erp_client, store=store)

    try:
        viewer_jwt = mint_dev_token(
            secret=secret,
            subject="analyst-01",
            roles=[Role.VIEWER],
            scopes=["mcp:read"],
        )
        operator_jwt = mint_dev_token(
            secret=secret,
            subject="operator-01",
            roles=[Role.OPERATOR],
            scopes=["mcp:read", "mcp:write"],
        )
        approver_jwt = mint_dev_token(
            secret=secret,
            subject="manager-01",
            roles=[Role.APPROVER],
            scopes=["mcp:read", "mcp:approve"],
        )

        read_res = await gateway.invoke_tool(
            "erp_list_customers", bearer_token=viewer_jwt, arguments={"limit": 5}
        )

        viewer_write_blocked = False
        try:
            await gateway.invoke_tool(
                "erp_create_quote",
                bearer_token=viewer_jwt,
                arguments={
                    "customer_id": "CUST-1001",
                    "currency": "USD",
                    "amount": 1500.0,
                    "summary": "Unauthorized quote attempt",
                },
            )
        except GatewayDeniedError:
            viewer_write_blocked = True

        approval_id = None
        try:
            await gateway.invoke_tool(
                "erp_create_quote",
                bearer_token=operator_jwt,
                arguments={
                    "customer_id": "CUST-1001",
                    "currency": "USD",
                    "amount": 4500.0,
                    "summary": "Valve spare parts kit",
                },
            )
        except GatewayDeniedError as exc:
            approval_id = exc.approval_id

        assert approval_id is not None
        await gateway.invoke_tool(
            "erp_approve_write",
            bearer_token=approver_jwt,
            arguments={"approval_id": approval_id, "notes": "Reviewed and approved."},
        )
        created = await gateway.invoke_tool(
            "erp_create_quote",
            bearer_token=operator_jwt,
            arguments={
                "customer_id": "CUST-1001",
                "currency": "USD",
                "amount": 4500.0,
                "summary": "Valve spare parts kit",
                "approval_id": approval_id,
            },
        )
        chain_ok, chain_errors = store.verify_chain()
        print(
            json.dumps(
                {
                    "customers_read": read_res["count"],
                    "viewer_write_blocked": viewer_write_blocked,
                    "approved_quote_id": created["quote"]["quote_id"],
                    "audit_events": len(store.list_audit_records()),
                    "audit_chain_valid": chain_ok,
                    "audit_errors": chain_errors,
                },
                indent=2,
            )
        )
        return 0 if (viewer_write_blocked and chain_ok) else 1
    finally:
        await erp_client.aclose()
        store.close()


def _cmd_serve(args: argparse.Namespace) -> int:
    if args.mode == "mock-erp":
        uvicorn.run(create_mock_erp_app(), host=args.host, port=args.port)
        return 0

    secret = os.environ.get("MCP_JWT_SIGNING_SECRET", "local-demo-signing-secret-at-least-32-bytes")
    verifier = JwtVerifier(
        secret_or_public_key=secret,
        issuer=os.environ.get("MCP_JWT_ISSUER", "https://idp.example.internal"),
        audience=os.environ.get("MCP_JWT_AUDIENCE", "enterprise-mcp-gateway"),
    )
    erp_client = ErpRestClient(base_url=os.environ.get("ERP_BASE_URL", "http://127.0.0.1:8090"))
    store = AuditAndApprovalStore(os.environ.get("MCP_AUDIT_DB_PATH", "mcp_audit.sqlite3"))
    gateway = McpGateway(verifier=verifier, erp_client=erp_client, store=store)
    mcp_server = create_mcp_server(gateway)
    mcp_server.run(transport="stdio")
    return 0


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    store = AuditAndApprovalStore(args.db)
    try:
        valid, errors = store.verify_chain()
        print(
            json.dumps(
                {
                    "db": args.db,
                    "record_count": len(store.list_audit_records()),
                    "valid": valid,
                    "errors": errors,
                },
                indent=2,
            )
        )
        return 0 if valid else 1
    finally:
        store.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-gateway",
        description="Enterprise MCP Gateway CLI (RBAC, write approvals, audit verification).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo-check", help="Run an end-to-end offline RBAC + approval check.")
    demo.add_argument("--db", default=":memory:")

    serve = sub.add_parser("serve", help="Run MCP server (stdio) or synthetic mock ERP API.")
    serve.add_argument("--mode", choices=("mcp-stdio", "mock-erp"), default="mcp-stdio")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8090)

    verify = sub.add_parser("verify-audit", help="Verify hash-chained SQLite audit integrity.")
    verify.add_argument("--db", required=True)

    args = parser.parse_args(argv)
    if args.command == "demo-check":
        return asyncio.run(_run_demo_check(args.db))
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "verify-audit":
        return _cmd_verify_audit(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
