"""Tool-level RBAC, OAuth scope enforcement, and approval-required write policies."""

from __future__ import annotations

from dataclasses import dataclass

from enterprise_mcp_gateway.schemas import AuthContext, Role, ToolAccessLevel


@dataclass(frozen=True)
class ToolPolicyRule:
    """Declarative access-control rule attached to each exposed MCP tool."""

    tool_name: str
    access_level: ToolAccessLevel
    allowed_roles: frozenset[Role]
    required_scope: str
    requires_approval: bool = False


@dataclass(frozen=True)
class PolicyVerdict:
    """Result returned by PolicyEngine.evaluate()."""

    allowed: bool
    requires_approval: bool
    reason: str


DEFAULT_TOOL_RULES: tuple[ToolPolicyRule, ...] = (
    ToolPolicyRule(
        tool_name="erp_list_customers",
        access_level=ToolAccessLevel.READ,
        allowed_roles=frozenset({Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN}),
        required_scope="mcp:read",
    ),
    ToolPolicyRule(
        tool_name="erp_get_customer",
        access_level=ToolAccessLevel.READ,
        allowed_roles=frozenset({Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN}),
        required_scope="mcp:read",
    ),
    ToolPolicyRule(
        tool_name="erp_list_quotes",
        access_level=ToolAccessLevel.READ,
        allowed_roles=frozenset({Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN}),
        required_scope="mcp:read",
    ),
    ToolPolicyRule(
        tool_name="erp_get_order",
        access_level=ToolAccessLevel.READ,
        allowed_roles=frozenset({Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN}),
        required_scope="mcp:read",
    ),
    ToolPolicyRule(
        tool_name="erp_create_quote",
        access_level=ToolAccessLevel.WRITE_APPROVAL_REQUIRED,
        allowed_roles=frozenset({Role.OPERATOR, Role.APPROVER, Role.ADMIN}),
        required_scope="mcp:write",
        requires_approval=True,
    ),
    ToolPolicyRule(
        tool_name="erp_update_order_status",
        access_level=ToolAccessLevel.WRITE_APPROVAL_REQUIRED,
        allowed_roles=frozenset({Role.OPERATOR, Role.APPROVER, Role.ADMIN}),
        required_scope="mcp:write",
        requires_approval=True,
    ),
    ToolPolicyRule(
        tool_name="erp_approve_write",
        access_level=ToolAccessLevel.APPROVAL_ACTION,
        allowed_roles=frozenset({Role.APPROVER, Role.ADMIN}),
        required_scope="mcp:approve",
    ),
    ToolPolicyRule(
        tool_name="gateway_audit_summary",
        access_level=ToolAccessLevel.AUDIT_READ,
        allowed_roles=frozenset({Role.ADMIN}),
        required_scope="mcp:audit",
    ),
)


class PolicyEngine:
    """Default-deny RBAC and OAuth2 scope policy engine for MCP tool calls."""

    def __init__(self, rules: tuple[ToolPolicyRule, ...] = DEFAULT_TOOL_RULES) -> None:
        self._rules: dict[str, ToolPolicyRule] = {rule.tool_name: rule for rule in rules}

    def get_rule(self, tool_name: str) -> ToolPolicyRule | None:
        return self._rules.get(tool_name)

    def evaluate(self, auth: AuthContext, tool_name: str) -> PolicyVerdict:
        """Evaluate whether auth is permitted to invoke tool_name (default deny)."""
        rule = self._rules.get(tool_name)
        if rule is None:
            return PolicyVerdict(
                allowed=False,
                requires_approval=False,
                reason=f"Tool '{tool_name}' is not registered in policy catalog (default deny).",
            )

        caller_roles = set(auth.roles)
        if not (caller_roles & rule.allowed_roles):
            allowed_list = sorted(r.value for r in rule.allowed_roles)
            return PolicyVerdict(
                allowed=False,
                requires_approval=rule.requires_approval,
                reason=(
                    f"Caller roles {sorted(r.value for r in caller_roles)} lack permission "
                    f"for '{tool_name}' (requires one of {allowed_list})."
                ),
            )

        if rule.required_scope not in auth.scopes:
            return PolicyVerdict(
                allowed=False,
                requires_approval=rule.requires_approval,
                reason=f"Caller token missing required OAuth scope '{rule.required_scope}'.",
            )

        return PolicyVerdict(
            allowed=True,
            requires_approval=rule.requires_approval,
            reason="Authorized by RBAC and scope policy.",
        )
