"""Strict Pydantic v2 schemas for auth claims, ERP records, write approvals, and audit events."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Role(StrEnum):
    """Canonical gateway RBAC roles mapped from enterprise IdP JWT claims."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    APPROVER = "approver"
    ADMIN = "admin"


class ToolAccessLevel(StrEnum):
    """Classification of MCP tool side-effect risk."""

    READ = "read"
    WRITE_APPROVAL_REQUIRED = "write_approval_required"
    APPROVAL_ACTION = "approval_action"
    AUDIT_READ = "audit_read"


class AuditDecision(StrEnum):
    """Outcome recorded on every MCP tool invocation."""

    ALLOWED = "allowed"
    DENIED_AUTH = "denied_auth"
    DENIED_POLICY = "denied_policy"
    DENIED_APPROVAL_REQUIRED = "denied_approval_required"
    DENIED_RATE_LIMIT = "denied_rate_limit"
    DENIED_VALIDATION = "denied_validation"
    ERROR = "error"


class ApprovalStatus(StrEnum):
    """State of a two-step write approval request."""

    PENDING = "pending"
    APPROVED = "approved"
    CONSUMED = "consumed"
    REJECTED = "rejected"


class AuthContext(BaseModel):
    """Verified caller identity extracted from an OAuth2/OIDC JWT."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    subject: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    roles: tuple[Role, ...]
    scopes: tuple[str, ...]
    token_id: str = Field(min_length=1, max_length=128)


class CustomerRecord(BaseModel):
    """Synthetic B2B CRM customer entity."""

    model_config = ConfigDict(extra="forbid")

    customer_id: str = Field(min_length=1, max_length=64)
    company_name: str = Field(min_length=1, max_length=128)
    region: str = Field(min_length=1, max_length=64)
    account_tier: str = Field(min_length=1, max_length=32)
    contact_email: str = Field(min_length=3, max_length=128)
    credit_limit_usd: float = Field(ge=0.0)


class QuoteRecord(BaseModel):
    """Synthetic commercial quote record."""

    model_config = ConfigDict(extra="forbid")

    quote_id: str = Field(min_length=1, max_length=64)
    customer_id: str = Field(min_length=1, max_length=64)
    currency: str = Field(min_length=3, max_length=3)
    amount: float = Field(gt=0.0)
    status: str = Field(min_length=1, max_length=32)
    summary: str = Field(min_length=1, max_length=256)
    created_by: str = Field(min_length=1, max_length=128)


class OrderRecord(BaseModel):
    """Synthetic ERP sales order entity."""

    model_config = ConfigDict(extra="forbid")

    order_id: str = Field(min_length=1, max_length=64)
    customer_id: str = Field(min_length=1, max_length=64)
    quote_id: str | None = None
    currency: str = Field(min_length=3, max_length=3)
    total_amount: float = Field(gt=0.0)
    status: str = Field(min_length=1, max_length=32)
    promised_ship_date: str = Field(min_length=10, max_length=10)


class CreateQuoteInput(BaseModel):
    """Validated arguments for creating a commercial quote via MCP."""

    model_config = ConfigDict(extra="forbid")

    customer_id: str = Field(min_length=1, max_length=64)
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    amount: float = Field(gt=0.0, le=500000.0)
    summary: str = Field(min_length=3, max_length=256)
    approval_id: str | None = Field(default=None, max_length=64)


class UpdateOrderStatusInput(BaseModel):
    """Validated arguments for mutating an order status via MCP."""

    model_config = ConfigDict(extra="forbid")

    order_id: str = Field(min_length=1, max_length=64)
    new_status: str = Field(pattern=r"^(confirmed|in_production|shipped|on_hold|cancelled)$")
    reason: str = Field(min_length=3, max_length=256)
    approval_id: str | None = Field(default=None, max_length=64)


class PendingApproval(BaseModel):
    """Two-step approval ticket required before executing high-impact write tools."""

    model_config = ConfigDict(extra="forbid")

    approval_id: str
    tool_name: str
    requested_by: str
    tenant_id: str
    payload_sha256: str
    scrubbed_arguments: dict[str, Any]
    status: ApprovalStatus
    approved_by: str | None = None
    decision_notes: str | None = None
    created_at: str
    resolved_at: str | None = None


class AuditRecord(BaseModel):
    """Append-only, hash-chained audit entry capturing allowed and blocked MCP calls."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int = Field(ge=1)
    event_id: str
    timestamp: str
    tool_name: str
    caller_subject: str
    tenant_id: str
    caller_roles: list[str]
    decision: AuditDecision
    reason: str
    scrubbed_arguments: dict[str, Any]
    trace_id: str
    latency_ms: float = Field(ge=0.0)
    prev_hash: str
    event_hash: str
