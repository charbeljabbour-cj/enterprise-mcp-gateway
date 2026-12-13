# ADR 0003: Dual-Cloud Private-Network Terraform Reference Architecture (AWS + Azure)

## Status

Accepted

## Context

Enterprise AI deployments rarely standardize on a single hyperscaler across customers or business units. Teams deploying an MCP gateway to internal ERP/CRM APIs need equivalent private-networking, identity, secrets, and observability guardrails whether their landing zone runs on AWS or Azure.

## Decision

Provide parallel, independently validated Terraform modules under `infra/aws` and `infra/azure`:
- **AWS (`infra/aws`)**: Isolated VPC with two private subnets, PrivateLink interface endpoints for Secrets Manager and CloudWatch Logs, least-privilege IAM roles, ECS Fargate behind an internal ALB, and API Gateway HTTP API with VPC Link and JWT Authorizer.
- **Azure (`infra/azure`)**: Dedicated VNet with delegated Container Apps subnet and Private Endpoints subnet, NSG rules, RBAC-only Key Vault with public network access disabled plus Private Endpoint and Private DNS Zone, Log Analytics + Application Insights, and internal-only Azure Container Apps with System-Assigned Managed Identity.

Both modules are formatted and validated in CI (`terraform fmt -check -recursive`, `terraform init -backend=false`, `terraform validate`) without requiring cloud credentials.

## Consequences

- Security invariants (private ingress, no plaintext secrets in task/container specs, managed identity / IAM role secret access, centralized logging) stay aligned across clouds.
- Infrastructure syntax and provider schemas stay continuously verified on every pull request.
