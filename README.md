# enterprise-mcp-gateway

Production-oriented reference implementation of an **Enterprise Model Context Protocol (MCP) Gateway** in Python 3.11+ (FastMCP + FastAPI) paired with **dual AWS and Azure Terraform Infrastructure-as-Code**.

Exposes controlled read and approval-gated write MCP tools over a synthetic B2B ERP/CRM REST service (`customers`, `quotes`, `orders`), enforcing OAuth2/JWT validation, default-deny tool-level RBAC, payload-bound two-step write approvals, per-caller rate limiting, PII-scrubbed hash-chained auditing, and OpenTelemetry tracing.

## Architecture

```mermaid
flowchart LR
    A["AI Agent / MCP Client"] -->|OAuth2 Bearer JWT| B["API Gateway / Internal Ingress<br/>(AWS HTTP API + VPC Link or Azure Container Apps)"]
    B --> C["FastMCP Gateway<br/>(enterprise_mcp_gateway)"]
    C --> D["1. JWT Verifier<br/>(iss, aud, exp, tid, roles, scp)"]
    D --> E["2. Token-Bucket Rate Limiter<br/>(per tenant + caller + tool)"]
    E --> F["3. Default-Deny RBAC Policy<br/>(Read vs Approval-Required Write)"]
    F -->|Write without approval| G["Stage Pending Approval<br/>(SHA-256 Payload Binding)"]
    F -->|Authorized Read / Approved Write| H["Private ERP / CRM REST API<br/>(FastAPI Mock or Enterprise Backend)"]
    C --> I["PII Scrubber + Hash-Chained Audit DB<br/>(SQLite + verify_chain)"]
    C --> J["OpenTelemetry Traces & Logs<br/>(CloudWatch / Azure Monitor)"]
```

## Tool-Level RBAC Policy Matrix

| MCP Tool | Access Level | Allowed Roles | Required Scope | Two-Step Approval |
| --- | --- | --- | --- | --- |
| `erp_list_customers` | `read` | `viewer`, `operator`, `approver`, `admin` | `mcp:read` | No |
| `erp_get_customer` | `read` | `viewer`, `operator`, `approver`, `admin` | `mcp:read` | No |
| `erp_list_quotes` | `read` | `viewer`, `operator`, `approver`, `admin` | `mcp:read` | No |
| `erp_get_order` | `read` | `viewer`, `operator`, `approver`, `admin` | `mcp:read` | No |
| `erp_create_quote` | `write_approval_required` | `operator`, `approver`, `admin` | `mcp:write` | Yes (payload-bound) |
| `erp_update_order_status` | `write_approval_required` | `operator`, `approver`, `admin` | `mcp:write` | Yes (payload-bound) |
| `erp_approve_write` | `approval_action` | `approver`, `admin` | `mcp:approve` | Enforces separation of duties |
| `gateway_audit_summary` | `audit_read` | `admin` | `mcp:audit` | No |

## Quickstart (Python)

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
# Install package and dev tools
uv sync --extra dev

# Lint, format check, strict type check, and full test suite
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src
uv run pytest -v

# Run offline RBAC + two-step approval + hash-chain audit demo
uv run mcp-gateway demo-check --db mcp_audit.sqlite3
uv run mcp-gateway verify-audit --db mcp_audit.sqlite3
```

### Running the Mock ERP and FastMCP Server Locally

```bash
# Terminal 1: Start synthetic ERP/CRM REST service
uv run mcp-gateway serve --mode mock-erp --host 127.0.0.1 --port 8090

# Terminal 2: Start FastMCP server over stdio
cp .env.example .env
uv run mcp-gateway serve --mode mcp-stdio
```

## Dual-Cloud Terraform Modules (`infra/aws` and `infra/azure`)

| Capability | AWS Module (`infra/aws`) | Azure Module (`infra/azure`) |
| --- | --- | --- |
| Network isolation | VPC, 2 private subnets, security groups, PrivateLink endpoints | VNet, delegated Container Apps subnet, Private Endpoints subnet, NSG |
| Compute & ingress | ECS Fargate + internal ALB + HTTP API Gateway VPC Link + JWT authorizer | Internal Azure Container Apps Environment + Container App |
| Identity & secrets | Least-privilege IAM execution/task roles + AWS Secrets Manager | System-Assigned Managed Identity + RBAC-only Key Vault + Private Endpoint + Private DNS |
| Observability | CloudWatch Log Group + ECS Container Insights + API access logs | Log Analytics Workspace + Application Insights |

Validate both modules locally without cloud credentials:

```bash
terraform fmt -check -recursive infra

cd infra/aws && terraform init -backend=false && terraform validate
cd ../azure && terraform init -backend=false && terraform validate
```

## Architecture Decision Records

- [ADR 0001: Tool-Level RBAC and Payload-Bound Two-Step Write Approvals](docs/adr/0001-tool-level-rbac-and-two-step-write-approvals.md)
- [ADR 0002: PII-Scrubbed, Hash-Chained Immutable Audit Trail](docs/adr/0002-pii-scrubbed-hash-chained-audit-trail.md)
- [ADR 0003: Dual-Cloud Private-Network Terraform Reference Architecture](docs/adr/0003-dual-cloud-private-network-terraform-architecture.md)

## License

MIT License. See [LICENSE](LICENSE).
