variable "project_id" {
  type        = string
  description = "GCP project ID where the Cloud Run v2 service, Eventarc trigger, and buckets are deployed."
}

variable "region" {
  type        = string
  default     = "us-central1"
  description = "GCP region for the Cloud Run v2 service, Eventarc trigger, and buckets."
}

variable "name" {
  type        = string
  default     = "dblog-gcp-ingestor"
  description = "Base name for Cloud Run service, Eventarc trigger, and service accounts."
}

variable "image" {
  type        = string
  description = "Container image URI for dblog-gcp (e.g. us-central1-docker.pkg.dev/PROJECT/REPO/dblog-gcp:latest)."
}

variable "source_bucket_name" {
  type        = string
  default     = ""
  description = "Existing GCS bucket receiving Cloud Logging sink exports. Leave empty to create a new bucket."
}

variable "output_bucket_name" {
  type        = string
  default     = ""
  description = "Existing GCS bucket for Parquet output. Leave empty to create a new bucket."
}

variable "output_prefix" {
  type        = string
  default     = ""
  description = "Optional key prefix prepended before the rendered partition key."
}

variable "output_partition" {
  type        = string
  default     = "instance"
  description = "Destination partition preset ('instance', 'day', 'hour', 'hive', 'org-day', 'org-hour', 'account') or custom template using {account}/{project}, {region}, {instance}, {date}, {hour}, {org}, {stream}, {file}."
}

variable "org_name" {
  type        = string
  default     = ""
  description = "Optional organization/tenant label used when output_partition contains {org}."
}

variable "source_retention_days" {
  type        = number
  default     = 7
  description = "Lifecycle deletion age (days) for raw JSON objects in the managed source bucket (0 disables)."
}

variable "delete_source" {
  type        = bool
  default     = false
  description = "Delete each raw JSON log file from the source bucket immediately after Parquet conversion."
}

variable "skip_invalid" {
  type        = bool
  default     = true
  description = "Skip malformed log entries instead of failing the whole GCS object."
}

variable "keep_raw" {
  type        = bool
  default     = false
  description = "Retain the raw log text column in Parquet output where supported."
}

variable "organization_id" {
  type        = string
  default     = ""
  description = "Optional GCP Organization ID. When set, creates an org-level Cloud Logging sink (include_children=true) routing Cloud SQL / AlloyDB logs into the source bucket."
}

variable "folder_id" {
  type        = string
  default     = ""
  description = "Optional GCP Folder ID. Used instead of organization_id to create a folder-level Cloud Logging sink."
}

variable "create_project_sink" {
  type        = bool
  default     = false
  description = "When true (and organization_id / folder_id are empty), creates a project-level Cloud Logging sink in project_id."
}

variable "log_sink_filter" {
  type = string
  default = <<-EOT
    (resource.type="cloudsql_database" OR resource.type="alloydb.googleapis.com/Instance")
    AND (
      logName:"cloudsql.googleapis.com%2Fpostgres.log"
      OR logName:"alloydb.googleapis.com%2Fpostgres.log"
      OR logName:"cloudsql.googleapis.com%2Fmysql.err"
      OR logName:"cloudsql.googleapis.com%2Fmysql-general.log"
      OR logName:"cloudsql.googleapis.com%2Fmysql-slow.log"
      OR logName:"cloudsql.googleapis.com%2Fsqlserver.err"
      OR logName:"cloudsql.googleapis.com%2Fsqlagent.out"
      OR logName:"cloudaudit.googleapis.com%2Fdata_access"
    )
  EOT
  description = "Cloud Logging filter for the managed org/folder/project sink."
}

variable "cpu" {
  type        = string
  default     = "2"
  description = "vCPU limit for each Cloud Run v2 instance."
}

variable "memory" {
  type        = string
  default     = "2Gi"
  description = "Memory limit for each Cloud Run v2 instance."
}

variable "max_instances" {
  type        = number
  default     = 20
  description = "Maximum Cloud Run v2 autoscaling instances."
}

variable "concurrency" {
  type        = number
  default     = 4
  description = "Maximum concurrent Eventarc requests per Cloud Run v2 instance."
}
