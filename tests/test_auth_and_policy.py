"""Unit tests for JWT verification, claim validation, and default-deny RBAC policy engine."""

from __future__ import annotations

import pytest

from enterprise_mcp_gateway.auth import AuthenticationError, JwtVerifier, mint_dev_token
from enterprise_mcp_gateway.policy import PolicyEngine
from enterprise_mcp_gateway.schemas import Role

SECRET = "unit-test-signing-secret-with-32-plus-bytes"


def test_jwt_verifier_accepts_valid_token_and_rejects_expired_or_wrong_audience() -> None:
    verifier = JwtVerifier(secret_or_public_key=SECRET)
    token = mint_dev_token(
        secret=SECRET,
        subject="analyst-01",
        roles=[Role.VIEWER],
        scopes=["mcp:read"],
    )
    auth = verifier.verify_bearer(f"Bearer {token}")
    assert auth.subject == "analyst-01"
    assert auth.roles == (Role.VIEWER,)
    assert "mcp:read" in auth.scopes

    expired = mint_dev_token(
        secret=SECRET,
        subject="analyst-01",
        roles=[Role.VIEWER],
        scopes=["mcp:read"],
        ttl_seconds=-10,
    )
    with pytest.raises(AuthenticationError, match="expired"):
        verifier.verify_bearer(expired)

    wrong_aud = mint_dev_token(
        secret=SECRET,
        subject="analyst-01",
        roles=[Role.VIEWER],
        scopes=["mcp:read"],
        audience="other-service",
    )
    with pytest.raises(AuthenticationError):
        verifier.verify_bearer(wrong_aud)


def test_policy_engine_enforces_roles_scopes_and_default_deny() -> None:
    verifier = JwtVerifier(secret_or_public_key=SECRET)
    policy = PolicyEngine()

    viewer = verifier.verify_bearer(
        mint_dev_token(secret=SECRET, subject="u-viewer", roles=[Role.VIEWER], scopes=["mcp:read"])
    )
    operator_no_scope = verifier.verify_bearer(
        mint_dev_token(
            secret=SECRET, subject="u-op-limited", roles=[Role.OPERATOR], scopes=["mcp:read"]
        )
    )
    operator_full = verifier.verify_bearer(
        mint_dev_token(
            secret=SECRET,
            subject="u-op",
            roles=[Role.OPERATOR],
            scopes=["mcp:read", "mcp:write"],
        )
    )

    assert policy.evaluate(viewer, "erp_list_customers").allowed is True
    assert policy.evaluate(viewer, "erp_create_quote").allowed is False
    assert policy.evaluate(operator_no_scope, "erp_create_quote").allowed is False

    op_write = policy.evaluate(operator_full, "erp_create_quote")
    assert op_write.allowed is True
    assert op_write.requires_approval is True

    unknown_tool = policy.evaluate(operator_full, "erp_drop_database")
    assert unknown_tool.allowed is False
    assert "default deny" in unknown_tool.reason
