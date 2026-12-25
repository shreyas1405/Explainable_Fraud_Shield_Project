output "load_balancer_ip" {
  description = "Point the domain's A record here."
  value       = google_compute_global_address.api.address
}

output "service_account" {
  value = google_service_account.api.email
}
