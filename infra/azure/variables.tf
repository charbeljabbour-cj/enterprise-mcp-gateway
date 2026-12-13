variable "location" {
  description = "Azure region for the MCP gateway stack."
  type        = string
  default     = "uaenorth"
}

variable "project_name" {
  description = "Short lowercase prefix used for naming Azure resources."
  type        = string
  default     = "mcpgw"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "dev"
}

variable "tenant_id" {
  description = "Microsoft Entra tenant UUID for Key Vault and OIDC validation."
  type        = string
  default     = "00000000-0000-0000-0000-000000000000"
}

variable "vnet_cidr" {
  description = "Address space for the isolated gateway VNet."
  type        = string
  default     = "10.1.0.0/16"
}

variable "container_apps_subnet_cidr" {
  description = "Delegated /23 subnet for Azure Container Apps workload profiles."
  type        = string
  default     = "10.1.0.0/23"
}

variable "private_endpoints_subnet_cidr" {
  description = "Dedicated subnet for Azure Private Endpoints."
  type        = string
  default     = "10.1.2.0/24"
}

variable "container_image" {
  description = "Container image URI for enterprise-mcp-gateway."
  type        = string
  default     = "ghcr.io/example-org/enterprise-mcp-gateway:0.1.0"
}

variable "jwt_issuer_url" {
  description = "OIDC issuer URL enforced by the MCP gateway."
  type        = string
  default     = "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0"
}

variable "jwt_audience" {
  description = "Expected JWT audience claim."
  type        = string
  default     = "enterprise-mcp-gateway"
}

variable "erp_base_url" {
  description = "Private upstream ERP/CRM REST endpoint."
  type        = string
  default     = "https://erp-internal.example.internal"
}

variable "log_retention_days" {
  description = "Log Analytics retention period in days."
  type        = number
  default     = 30
}
