variable "aws_region" {
  description = "AWS region for deploying the MCP gateway stack."
  type        = string
  default     = "me-central-1"
}

variable "project_name" {
  description = "Short lowercase prefix for resource naming."
  type        = string
  default     = "mcp-gw"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "dev"
}

variable "vpc_cidr" {
  description = "CIDR block for the isolated gateway VPC."
  type        = string
  default     = "10.0.0.0/16"
}

variable "private_subnet_cidrs" {
  description = "Two private subnet CIDRs across distinct availability zones."
  type        = list(string)
  default     = ["10.0.10.0/24", "10.0.20.0/24"]
}

variable "availability_zones" {
  description = "Availability zones corresponding to private_subnet_cidrs."
  type        = list(string)
  default     = ["me-central-1a", "me-central-1b"]
}

variable "container_image" {
  description = "Container image URI for the enterprise-mcp-gateway service."
  type        = string
  default     = "ghcr.io/example-org/enterprise-mcp-gateway:0.1.0"
}

variable "jwt_issuer_url" {
  description = "OIDC issuer URL enforced by API Gateway JWT authorizer."
  type        = string
  default     = "https://idp.example.com"
}

variable "jwt_audience" {
  description = "Expected JWT audience claim."
  type        = string
  default     = "enterprise-mcp-gateway"
}

variable "erp_base_url" {
  description = "Private upstream ERP/CRM REST API endpoint."
  type        = string
  default     = "https://erp-internal.example.internal"
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention period in days."
  type        = number
  default     = 30
}
