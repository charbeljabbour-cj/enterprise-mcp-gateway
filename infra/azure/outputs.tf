output "resource_group_name" {
  description = "Azure Resource Group containing the MCP gateway resources."
  value       = azurerm_resource_group.gateway.name
}

output "container_app_fqdn" {
  description = "Internal FQDN of the Azure Container App hosting the MCP gateway."
  value       = azurerm_container_app.gateway.ingress[0].fqdn
}

output "key_vault_uri" {
  description = "URI of the private-only Azure Key Vault."
  value       = azurerm_key_vault.gateway.vault_uri
}

output "log_analytics_workspace_id" {
  description = "Log Analytics workspace ID for telemetry and audit log export."
  value       = azurerm_log_analytics_workspace.gateway.id
}
