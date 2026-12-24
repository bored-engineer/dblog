variable "resource_group_name" {
  type        = string
  description = "Existing Azure Resource Group name for the Container Apps Job and managed resources."
}

variable "location" {
  type        = string
  default     = "eastus"
  description = "Azure region for the Container Apps Environment and Job."
}

variable "name" {
  type        = string
  default     = "dblog-azure-ingestor"
  description = "Base name for the Container Apps Environment, Job, and Managed Identity."
}

variable "image" {
  type        = string
  description = "Container image URI for dblog-azure (e.g. myacr.azurecr.io/dblog-azure:latest)."
}

variable "source_storage_account_id" {
  type        = string
  description = "ARM resource ID of the Storage Account receiving Azure Monitor diagnostic settings (insights-logs-* containers)."
}

variable "source_storage_account_url" {
  type        = string
  description = "Blob service URL of the source Storage Account (e.g. https://<account>.blob.core.windows.net)."
}

variable "output_storage_account_id" {
  type        = string
  default     = ""
  description = "Optional ARM resource ID of an existing output Storage Account. Leave empty to create a new Storage Account."
}

variable "output_storage_account_url" {
  type        = string
  default     = ""
  description = "Blob service URL of the existing output Storage Account (required if output_storage_account_id is set)."
}

variable "output_storage_account_name" {
  type        = string
  default     = ""
  description = "Globally unique 3-24 char lowercase alphanumeric name for the managed output Storage Account (required when output_storage_account_id is empty)."
}

variable "output_container_name" {
  type        = string
  default     = "dblog-parquet"
  description = "Blob container name in the output Storage Account for Parquet files."
}

variable "output_prefix" {
  type        = string
  default     = ""
  description = "Optional blob prefix prepended before the rendered partition key."
}

variable "output_partition" {
  type        = string
  default     = "instance"
  description = "Destination partition preset ('instance', 'day', 'hour', 'hive', 'org-day', 'org-hour', 'account') or custom template using {subscription}, {resource_group}, {instance}, {date}, {hour}, {org}, {stream}, {file}."
}

variable "org_name" {
  type        = string
  default     = ""
  description = "Optional organization/tenant label used when output_partition contains {org}."
}

variable "cron_expression" {
  type        = string
  default     = "15 * * * *"
  description = "UTC cron schedule for the Container Apps Job (default: 15 minutes past every hour)."
}

variable "grace_period_minutes" {
  type        = number
  default     = 10
  description = "Minutes after a PT1H.json hour closes before it is eligible for ingestion."
}

variable "lookback_hours" {
  type        = number
  default     = 0
  description = "Optional lookback cutoff in hours (0 disables cutoff and backfills all completed blobs)."
}

variable "concurrency" {
  type        = number
  default     = 4
  description = "Number of blobs converted concurrently per job execution."
}

variable "skip_invalid" {
  type        = bool
  default     = true
  description = "Skip malformed log entries instead of failing the blob."
}

variable "keep_raw" {
  type        = bool
  default     = false
  description = "Retain raw log text column in Parquet output where supported."
}

variable "delete_source" {
  type        = bool
  default     = false
  description = "Delete source PT1H.json blobs after durable Parquet conversion."
}

variable "cpu" {
  type        = number
  default     = 1.0
  description = "vCPU allocation for the Container Apps Job replica."
}

variable "memory" {
  type        = string
  default     = "2Gi"
  description = "Memory allocation for the Container Apps Job replica."
}
