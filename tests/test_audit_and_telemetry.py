"""Tests for OpenTelemetry spans, audit chain tamper detection, and CLI commands."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import httpx
import pytest

from enterprise_mcp_gateway.audit import AuditAndApprovalStore
from enterprise_mcp_gateway.auth import JwtVerifier, mint_dev_token
from enterprise_mcp_gateway.cli import main
from enterprise_mcp_gateway.erp_client import ErpRestClient
from enterprise_mcp_gateway.gateway import McpGateway
from enterprise_mcp_gateway.mock_erp import create_mock_erp_app
from enterprise_mcp_gateway.schemas import Role
from enterprise_mcp_gateway.telemetry import build_telemetry

SECRET = "telemetry-audit-test-secret-at-least-32-chars"


async def test_gateway_emits_otel_spans_and_detects_audit_tampering(tmp_path: Path) -> None:
    db_file = tmp_path / "mcp_audit.sqlite3"
    telemetry = build_telemetry(service_name="test-mcp-gateway", enable_console=False)
    app = create_mock_erp_app()
    erp = ErpRestClient(transport=httpx.ASGITransport(app=app))
    store = AuditAndApprovalStore(db_file)
    gateway = McpGateway(
        verifier=JwtVerifier(secret_or_public_key=SECRET),
        erp_client=erp,
        store=store,
        telemetry=telemetry,
    )
    try:
        token = mint_dev_token(
            secret=SECRET, subject="admin-01", roles=[Role.ADMIN], scopes=["mcp:read", "mcp:audit"]
        )
        await gateway.invoke_tool("erp_list_customers", bearer_token=token, arguments={})
        summary = await gateway.invoke_tool(
            "gateway_audit_summary", bearer_token=token, arguments={}
        )
        assert summary["audit_chain_valid"] is True
        assert summary["record_count"] >= 1

        span_names = [s.name for s in telemetry.memory_exporter.get_finished_spans()]
        assert "mcp.gateway.invoke" in span_names
        assert "mcp.auth.verify" in span_names
        assert "mcp.policy.evaluate" in span_names
        assert "mcp.upstream.request" in span_names
    finally:
        await erp.aclose()
        store.close()

    # Tamper directly with SQLite row and confirm chain verification catches it.
    conn = sqlite3.connect(str(db_file))
    with conn:
        conn.execute("UPDATE audit_records SET caller_subject = 'tampered' WHERE seq = 1")
    conn.close()

    verifier_store = AuditAndApprovalStore(db_file)
    try:
        valid, errors = verifier_store.verify_chain()
        assert valid is False
        assert any("Hash mismatch" in err for err in errors)
    finally:
        verifier_store.close()


def test_cli_demo_check_and_verify_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "cli_demo.sqlite3"
    exit_demo = main(["demo-check", "--db", str(db_path)])
    assert exit_demo == 0
    demo_out = json.loads(capsys.readouterr().out)
    assert demo_out["viewer_write_blocked"] is True
    assert demo_out["audit_chain_valid"] is True

    exit_verify = main(["verify-audit", "--db", str(db_path)])
    assert exit_verify == 0
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["valid"] is True
