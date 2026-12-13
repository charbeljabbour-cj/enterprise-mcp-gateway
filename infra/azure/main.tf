locals {
  name_prefix = "${var.project_name}-${var.environment}"
  kv_name     = substr(replace("kv-${var.project_name}-${var.environment}", "_", "-"), 0, 24)
  common_tags = {
    project     = var.project_name
    environment = var.environment
    managed_by  = "terraform"
  }
}

resource "azurerm_resource_group" "gateway" {
  name     = "rg-${local.name_prefix}"
  location = var.location
  tags     = local.common_tags
}

# ------------------------------------------------------------------------------
# Networking: VNet, Subnets, NSG, Private DNS Zone for Key Vault
# ------------------------------------------------------------------------------

resource "azurerm_virtual_network" "gateway" {
  name                = "vnet-${local.name_prefix}"
  location            = azurerm_resource_group.gateway.location
  resource_group_name = azurerm_resource_group.gateway.name
  address_space       = [var.vnet_cidr]
  tags                = local.common_tags
}

resource "azurerm_subnet" "container_apps" {
  name                 = "snet-container-apps"
  resource_group_name  = azurerm_resource_group.gateway.name
  virtual_network_name = azurerm_virtual_network.gateway.name
  address_prefixes     = [var.container_apps_subnet_cidr]

  delegation {
    name = "container-apps-delegation"

    service_delegation {
      name    = "Microsoft.App/environments"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_subnet" "private_endpoints" {
  name                              = "snet-private-endpoints"
  resource_group_name               = azurerm_resource_group.gateway.name
  virtual_network_name              = azurerm_virtual_network.gateway.name
  address_prefixes                  = [var.private_endpoints_subnet_cidr]
  private_endpoint_network_policies = "Disabled"
}

resource "azurerm_network_security_group" "private_endpoints" {
  name                = "nsg-${local.name_prefix}-pe"
  location            = azurerm_resource_group.gateway.location
  resource_group_name = azurerm_resource_group.gateway.name
  tags                = local.common_tags

  security_rule {
    name                       = "AllowHttpsFromVNet"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = "VirtualNetwork"
  }
}

resource "azurerm_subnet_network_security_group_association" "private_endpoints" {
  subnet_id                 = azurerm_subnet.private_endpoints.id
  network_security_group_id = azurerm_network_security_group.private_endpoints.id
}

# ------------------------------------------------------------------------------
# Azure Monitor: Log Analytics & Application Insights
# ------------------------------------------------------------------------------

resource "azurerm_log_analytics_workspace" "gateway" {
  name                = "law-${local.name_prefix}"
  location            = azurerm_resource_group.gateway.location
  resource_group_name = azurerm_resource_group.gateway.name
  sku                 = "PerGB2018"
  retention_in_days   = var.log_retention_days
  tags                = local.common_tags
}

resource "azurerm_application_insights" "gateway" {
  name                = "appi-${local.name_prefix}"
  location            = azurerm_resource_group.gateway.location
  resource_group_name = azurerm_resource_group.gateway.name
  workspace_id        = azurerm_log_analytics_workspace.gateway.id
  application_type    = "web"
  tags                = local.common_tags
}

# ------------------------------------------------------------------------------
# Azure Key Vault with RBAC + Private Endpoint + Private DNS
# ------------------------------------------------------------------------------

resource "azurerm_key_vault" "gateway" {
  name                          = local.kv_name
  location                      = azurerm_resource_group.gateway.location
  resource_group_name           = azurerm_resource_group.gateway.name
  tenant_id                     = var.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  purge_protection_enabled      = true
  soft_delete_retention_days    = 7
  public_network_access_enabled = false

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
  }

  tags = local.common_tags
}

resource "azurerm_private_dns_zone" "key_vault" {
  name                = "privatelink.vaultcore.azure.net"
  resource_group_name = azurerm_resource_group.gateway.name
  tags                = local.common_tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "key_vault" {
  name                  = "link-${local.name_prefix}-kv"
  resource_group_name   = azurerm_resource_group.gateway.name
  private_dns_zone_name = azurerm_private_dns_zone.key_vault.name
  virtual_network_id    = azurerm_virtual_network.gateway.id
}

resource "azurerm_private_endpoint" "key_vault" {
  name                = "pe-${local.name_prefix}-kv"
  location            = azurerm_resource_group.gateway.location
  resource_group_name = azurerm_resource_group.gateway.name
  subnet_id           = azurerm_subnet.private_endpoints.id
  tags                = local.common_tags

  private_service_connection {
    name                           = "psc-${local.name_prefix}-kv"
    private_connection_resource_id = azurerm_key_vault.gateway.id
    subresource_names              = ["vault"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "kv-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.key_vault.id]
  }
}

# ------------------------------------------------------------------------------
# Azure Container Apps (Internal VNet Ingress + Managed Identity)
# ------------------------------------------------------------------------------

resource "azurerm_container_app_environment" "gateway" {
  name                           = "cae-${local.name_prefix}"
  location                       = azurerm_resource_group.gateway.location
  resource_group_name            = azurerm_resource_group.gateway.name
  log_analytics_workspace_id     = azurerm_log_analytics_workspace.gateway.id
  infrastructure_subnet_id       = azurerm_subnet.container_apps.id
  internal_load_balancer_enabled = true
  tags                           = local.common_tags
}

resource "azurerm_container_app" "gateway" {
  name                         = "ca-${local.name_prefix}"
  container_app_environment_id = azurerm_container_app_environment.gateway.id
  resource_group_name          = azurerm_resource_group.gateway.name
  revision_mode                = "Single"
  tags                         = local.common_tags

  identity {
    type = "SystemAssigned"
  }

  ingress {
    external_enabled = false
    target_port      = 8080
    transport        = "http"

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = 1
    max_replicas = 5

    container {
      name   = "mcp-gateway"
      image  = var.container_image
      cpu    = 0.5
      memory = "1Gi"

      env {
        name  = "MCP_JWT_ISSUER"
        value = var.jwt_issuer_url
      }

      env {
        name  = "MCP_JWT_AUDIENCE"
        value = var.jwt_audience
      }

      env {
        name  = "ERP_BASE_URL"
        value = var.erp_base_url
      }

      env {
        name  = "APPLICATIONINSIGHTS_CONNECTION_STRING"
        value = azurerm_application_insights.gateway.connection_string
      }
    }
  }
}

resource "azurerm_role_assignment" "container_app_kv_secrets_user" {
  scope                = azurerm_key_vault.gateway.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_container_app.gateway.identity[0].principal_id
}
