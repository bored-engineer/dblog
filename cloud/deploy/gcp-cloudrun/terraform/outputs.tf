output "service_uri" {
  description = "URI of the deployed Cloud Run v2 service."
  value       = google_cloud_run_v2_service.ingestor.uri
}

output "source_bucket" {
  description = "GCS bucket receiving raw Cloud Logging JSON exports."
  value       = local.source_bucket
}

output "output_bucket" {
  description = "GCS bucket receiving partitioned Parquet output."
  value       = local.output_bucket
}

output "eventarc_trigger_name" {
  description = "Name of the Eventarc GCS finalized trigger."
  value       = google_eventarc_trigger.gcs_finalized.name
}

output "sink_writer_identity" {
  description = "Writer identity of the created Cloud Logging sink (if managed by this module)."
  value = (
    var.organization_id != "" ? google_logging_organization_sink.org_sink[0].writer_identity :
    var.folder_id != "" ? google_logging_folder_sink.folder_sink[0].writer_identity :
    var.create_project_sink ? google_logging_project_sink.project_sink[0].writer_identity :
    ""
  )
}
