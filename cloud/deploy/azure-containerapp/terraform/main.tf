locals {
  create_output_account = var.output_storage_account_id == ""
  output_account_id     = local.create_output_account ? azurerm_storage_account.output[0].id : var.output_storage_account_id
  output_account_url    = local.create_output_account ? azurerm_storage_account.output[0].primary_blob_endpoint : var.output_storage_account_url
}

resource "azurerm_user_assigned_identity" "job" {
  name                = "${var.name}-id"
  resource_group_name = var.resource_group_name
  location            = var.location
}

resource "azurerm_storage_account" "output" {
  count                           = local.create_output_account ? 1 : 0
  name                            = var.output_storage_account_name
  resource_group_name             = var.resource_group_name
  location                        = var.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = false
  min_tls_version                 = "TLS1_2"
  shared_access_key_enabled       = false
}

resource "azurerm_storage_container" "output" {
  count                 = local.create_output_account ? 1 : 0
  name                  = var.output_container_name
  storage_account_id    = azurerm_storage_account.output[0].id
  container_access_type = "private"
}

resource "azurerm_role_assignment" "source_read" {
  scope                = var.source_storage_account_id
  role_definition_name = var.delete_source ? "Storage Blob Data Contributor" : "Storage Blob Data Reader"
  principal_id         = azurerm_user_assigned_identity.job.principal_id
}

resource "azurerm_role_assignment" "output_write" {
  scope                = local.output_account_id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_user_assigned_identity.job.principal_id
}

resource "azurerm_log_analytics_workspace" "env" {
  name                = "${var.name}-law"
  location            = var.location
  resource_group_name = var.resource_group_name
  sku                 = "PerGB2018"
  retention_in_days   = 30
}

resource "azurerm_container_app_environment" "env" {
  name                       = "${var.name}-env"
  location                   = var.location
  resource_group_name        = var.resource_group_name
  log_analytics_workspace_id = azurerm_log_analytics_workspace.env.id
}

resource "azurerm_container_app_job" "ingestor" {
  name                         = var.name
  location                     = var.location
  resource_group_name          = var.resource_group_name
  container_app_environment_id = azurerm_container_app_environment.env.id

  replica_timeout_in_seconds = 1800
  replica_retry_limit        = 2

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.job.id]
  }

  schedule_trigger_config {
    cron_expression          = var.cron_expression
    parallelism              = 1
    replica_completion_count = 1
  }

  template {
    container {
      name   = "dblog-azure"
      image  = var.image
      cpu    = var.cpu
      memory = var.memory

      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.job.client_id
      }
      env {
        name  = "DBLOG_SOURCE_ACCOUNT_URL"
        value = var.source_storage_account_url
      }
      env {
        name  = "DBLOG_OUTPUT_ACCOUNT_URL"
        value = local.output_account_url
      }
      env {
        name  = "DBLOG_OUTPUT_CONTAINER"
        value = var.output_container_name
      }
      env {
        name  = "DBLOG_OUTPUT_PREFIX"
        value = var.output_prefix
      }
      env {
        name  = "DBLOG_OUTPUT_PARTITION"
        value = var.output_partition
      }
      env {
        name  = "DBLOG_ORG_NAME"
        value = var.org_name
      }
      env {
        name  = "DBLOG_GRACE_PERIOD_MINUTES"
        value = tostring(var.grace_period_minutes)
      }
      env {
        name  = "DBLOG_LOOKBACK_HOURS"
        value = tostring(var.lookback_hours)
      }
      env {
        name  = "DBLOG_CONCURRENCY"
        value = tostring(var.concurrency)
      }
      env {
        name  = "DBLOG_SKIP_INVALID"
        value = tostring(var.skip_invalid)
      }
      env {
        name  = "DBLOG_KEEP_RAW"
        value = tostring(var.keep_raw)
      }
      env {
        name  = "DBLOG_DELETE_SOURCE"
        value = tostring(var.delete_source)
      }
    }
  }

  depends_on = [
    azurerm_role_assignment.source_read,
    azurerm_role_assignment.output_write,
  ]
}
