# Reference design. Checked with fmt and validate only; never applied.

resource "google_project_service" "required" {
  for_each           = toset(["compute.googleapis.com", "run.googleapis.com", "secretmanager.googleapis.com"])
  service            = each.value
  disable_on_destroy = false
}

# --- Identity: the service may read one secret and nothing else ---

resource "google_service_account" "api" {
  account_id   = "fraud-shield-api"
  display_name = "Fraud Shield API"
}

# The value is added outside Terraform, so it never lands in the state file:
#   gcloud secrets versions add fraud-shield-api-key --data-file=-
resource "google_secret_manager_secret" "api_key" {
  secret_id = "fraud-shield-api-key"
  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }
  depends_on = [google_project_service.required]
}

resource "google_secret_manager_secret_iam_member" "api_reads_key" {
  secret_id = google_secret_manager_secret.api_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.api.member
}

# --- API: reachable only through the load balancer ---

resource "google_cloud_run_v2_service" "api" {
  name                = "fraud-shield-api"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  deletion_protection = true

  template {
    service_account                  = google_service_account.api.email
    timeout                          = "10s"
    max_instance_request_concurrency = 40

    # shortcut: alerts sit in SQLite inside one instance and are lost when it stops; move them to Cloud SQL before raising this
    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }

    containers {
      image = var.image
      ports {
        container_port = 8010
      }
      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
      }
      env {
        name  = "FRAUD_SHIELD_HOST"
        value = "0.0.0.0"
      }
      # Every caller arrives from Google's proxy address, so this is a total cap. Cloud Armor limits each client.
      env {
        name  = "FRAUD_SHIELD_RATE_LIMIT"
        value = "6000"
      }
      env {
        name = "FRAUD_SHIELD_API_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.api_key.secret_id
            version = "latest"
          }
        }
      }
      startup_probe {
        http_get {
          path = "/health"
          port = 8010
        }
        period_seconds    = 3
        failure_threshold = 10
      }
    }
  }

  depends_on = [google_secret_manager_secret_iam_member.api_reads_key]
}

resource "google_cloud_run_v2_service_iam_member" "invokers" {
  for_each = toset(var.invoker_members)
  name     = google_cloud_run_v2_service.api.name
  location = var.region
  role     = "roles/run.invoker"
  member   = each.value
}

# --- Placeholder for a hosted model, off by default ---

resource "google_vertex_ai_endpoint" "model" {
  count        = var.enable_vertex_endpoint ? 1 : 0
  name         = "1001"
  display_name = "fraud-shield-model"
  location     = var.region
}
