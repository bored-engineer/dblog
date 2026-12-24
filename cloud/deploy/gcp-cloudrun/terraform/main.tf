data "google_project" "current" {
  project_id = var.project_id
}

locals {
  create_source_bucket = var.source_bucket_name == ""
  create_output_bucket = var.output_bucket_name == ""
  source_bucket        = local.create_source_bucket ? google_storage_bucket.source[0].name : var.source_bucket_name
  output_bucket        = local.create_output_bucket ? google_storage_bucket.output[0].name : var.output_bucket_name
}

resource "google_storage_bucket" "source" {
  count                       = local.create_source_bucket ? 1 : 0
  project                     = var.project_id
  name                        = "${var.project_id}-${var.name}-raw-logs"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  dynamic "lifecycle_rule" {
    for_each = var.source_retention_days > 0 ? [1] : []
    content {
      condition {
        age = var.source_retention_days
      }
      action {
        type = "Delete"
      }
    }
  }
}

resource "google_storage_bucket" "output" {
  count                       = local.create_output_bucket ? 1 : 0
  project                     = var.project_id
  name                        = "${var.project_id}-${var.name}-parquet"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
}

resource "google_service_account" "run" {
  project      = var.project_id
  account_id   = "${var.name}-run"
  display_name = "dblog Cloud Run v2 ingestor"
}

resource "google_service_account" "eventarc" {
  project      = var.project_id
  account_id   = "${var.name}-trigger"
  display_name = "dblog Eventarc GCS trigger"
}

resource "google_storage_bucket_iam_member" "run_source_read" {
  bucket = local.source_bucket
  role   = var.delete_source ? "roles/storage.objectUser" : "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.run.email}"
}

resource "google_storage_bucket_iam_member" "run_output_write" {
  bucket = local.output_bucket
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.run.email}"
}

# Required for Eventarc Cloud Storage triggers (GCS publishes via Pub/Sub).
resource "google_project_iam_member" "gcs_pubsub_publisher" {
  project = var.project_id
  role    = "roles/pubsub.publisher"
  member  = "serviceAccount:service-${data.google_project.current.number}@gs-project-accounts.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "eventarc_receiver" {
  project = var.project_id
  role    = "roles/eventarc.eventReceiver"
  member  = "serviceAccount:${google_service_account.eventarc.email}"
}

resource "google_cloud_run_v2_service" "ingestor" {
  project  = var.project_id
  name     = var.name
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_ONLY"

  template {
    service_account                  = google_service_account.run.email
    timeout                          = "900s"
    max_instance_request_concurrency = var.concurrency

    scaling {
      min_instance_count = 0
      max_instance_count = var.max_instances
    }

    containers {
      image = var.image

      resources {
        limits = {
          cpu    = var.cpu
          memory = var.memory
        }
        cpu_idle = true
      }

      env {
        name  = "DBLOG_OUTPUT_BUCKET"
        value = local.output_bucket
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

      startup_probe {
        http_get {
          path = "/healthz"
        }
      }

      liveness_probe {
        http_get {
          path = "/healthz"
        }
      }
    }
  }
}

resource "google_cloud_run_v2_service_iam_member" "eventarc_invoker" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.ingestor.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.eventarc.email}"
}

resource "google_eventarc_trigger" "gcs_finalized" {
  project         = var.project_id
  name            = "${var.name}-gcs-finalized"
  location        = var.region
  service_account = google_service_account.eventarc.email

  matching_criteria {
    attribute = "type"
    value     = "google.cloud.storage.object.v1.finalized"
  }

  matching_criteria {
    attribute = "bucket"
    value     = local.source_bucket
  }

  destination {
    cloud_run_service {
      service = google_cloud_run_v2_service.ingestor.name
      region  = var.region
      path    = "/"
    }
  }

  depends_on = [
    google_project_iam_member.gcs_pubsub_publisher,
    google_project_iam_member.eventarc_receiver,
    google_cloud_run_v2_service_iam_member.eventarc_invoker,
  ]
}

# Optional Org-level Cloud Logging Sink (aggregates all projects in the org).
resource "google_logging_organization_sink" "org_sink" {
  count            = var.organization_id != "" ? 1 : 0
  name             = "${var.name}-org-sink"
  org_id           = var.organization_id
  destination      = "storage.googleapis.com/${local.source_bucket}"
  filter           = var.log_sink_filter
  include_children = true
}

resource "google_storage_bucket_iam_member" "org_sink_writer" {
  count  = var.organization_id != "" ? 1 : 0
  bucket = local.source_bucket
  role   = "roles/storage.objectCreator"
  member = google_logging_organization_sink.org_sink[0].writer_identity
}

# Optional Folder-level Cloud Logging Sink.
resource "google_logging_folder_sink" "folder_sink" {
  count            = var.organization_id == "" && var.folder_id != "" ? 1 : 0
  name             = "${var.name}-folder-sink"
  folder           = var.folder_id
  destination      = "storage.googleapis.com/${local.source_bucket}"
  filter           = var.log_sink_filter
  include_children = true
}

resource "google_storage_bucket_iam_member" "folder_sink_writer" {
  count  = var.organization_id == "" && var.folder_id != "" ? 1 : 0
  bucket = local.source_bucket
  role   = "roles/storage.objectCreator"
  member = google_logging_folder_sink.folder_sink[0].writer_identity
}

# Optional Project-level Cloud Logging Sink.
resource "google_logging_project_sink" "project_sink" {
  count                  = var.organization_id == "" && var.folder_id == "" && var.create_project_sink ? 1 : 0
  project                = var.project_id
  name                   = "${var.name}-project-sink"
  destination            = "storage.googleapis.com/${local.source_bucket}"
  filter                 = var.log_sink_filter
  unique_writer_identity = true
}

resource "google_storage_bucket_iam_member" "project_sink_writer" {
  count  = var.organization_id == "" && var.folder_id == "" && var.create_project_sink ? 1 : 0
  bucket = local.source_bucket
  role   = "roles/storage.objectCreator"
  member = google_logging_project_sink.project_sink[0].writer_identity
}
