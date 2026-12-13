"""OAuth2 / OIDC JWT verification with strict issuer, audience, expiry, role, and scope checks."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt

from enterprise_mcp_gateway.schemas import AuthContext, Role


class AuthenticationError(Exception):
    """Raised when a bearer token is missing, malformed, expired, or invalid."""


class JwtVerifier:
    """Strict JWT validator enforcing signature, issuer, audience, and claim schemas."""

    def __init__(
        self,
        *,
        secret_or_public_key: str,
        issuer: str = "https://idp.example.internal",
        audience: str = "enterprise-mcp-gateway",
        algorithms: tuple[str, ...] = ("HS256",),
    ) -> None:
        if len(secret_or_public_key) < 32 and "HS256" in algorithms:
            raise ValueError("HS256 signing secret must be at least 32 characters.")
        self._key = secret_or_public_key
        self._issuer = issuer
        self._audience = audience
        self._algorithms = list(algorithms)

    def verify_bearer(self, authorization_or_token: str) -> AuthContext:
        """Validate a raw JWT or 'Bearer <token>' string and return an immutable AuthContext."""
        raw = authorization_or_token.strip()
        if raw.lower().startswith("bearer "):
            raw = raw[7:].strip()
        if not raw:
            raise AuthenticationError("Missing bearer token.")

        try:
            claims: dict[str, Any] = jwt.decode(
                raw,
                self._key,
                algorithms=self._algorithms,
                audience=self._audience,
                issuer=self._issuer,
                options={"require": ["sub", "iss", "aud", "exp", "iat", "jti"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError(f"JWT verification failed: {exc}") from None

        raw_roles = claims.get("roles", [])
        if not isinstance(raw_roles, list) or not raw_roles:
            raise AuthenticationError("JWT missing required 'roles' claim.")
        try:
            parsed_roles = tuple(Role(str(role)) for role in raw_roles)
        except ValueError as exc:
            raise AuthenticationError(f"Unsupported role in JWT: {exc}") from None

        raw_scope = claims.get("scp") or claims.get("scope") or ""
        if isinstance(raw_scope, str):
            scopes = tuple(part for part in raw_scope.split() if part)
        elif isinstance(raw_scope, list):
            scopes = tuple(str(part) for part in raw_scope if str(part))
        else:
            raise AuthenticationError("Invalid scope claim format.")

        tenant_id = str(claims.get("tid", "")).strip()
        if not tenant_id:
            raise AuthenticationError("JWT missing required tenant claim 'tid'.")

        return AuthContext(
            subject=str(claims["sub"]),
            tenant_id=tenant_id,
            roles=parsed_roles,
            scopes=scopes,
            token_id=str(claims["jti"]),
        )


def mint_dev_token(
    *,
    secret: str,
    subject: str,
    roles: list[Role],
    scopes: list[str],
    tenant_id: str = "tenant-synthetic-01",
    issuer: str = "https://idp.example.internal",
    audience: str = "enterprise-mcp-gateway",
    ttl_seconds: int = 900,
) -> str:
    """Create a signed HS256 JWT for local development and automated test suites."""
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": subject,
        "tid": tenant_id,
        "iss": issuer,
        "aud": audience,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "jti": f"jti-{uuid.uuid4().hex[:12]}",
        "roles": [r.value for r in roles],
        "scp": " ".join(scopes),
    }
    return jwt.encode(payload, secret, algorithm="HS256")
