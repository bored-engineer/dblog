output "container_app_job_id" {
  description = "ARM resource ID of the deployed Azure Container Apps Job."
  value       = azurerm_container_app_job.ingestor.id
}

output "managed_identity_principal_id" {
  description = "Principal ID of the User-Assigned Managed Identity used by the job."
  value       = azurerm_user_assigned_identity.job.principal_id
}

output "output_storage_account_url" {
  description = "Blob service URL of the Parquet output Storage Account."
  value       = local.output_account_url
}
