variable "project_id" {
  type        = string
  description = "Google Cloud project to deploy into."
}

variable "region" {
  type        = string
  description = "Mumbai by default, so data stays in India."
  default     = "asia-south1"
}

variable "image" {
  type        = string
  description = "API image in Artifact Registry, pinned by digest."
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.image))
    error_message = "Pin the image by digest: .../fraud-shield-api@sha256:<64 hex characters>."
  }
}

variable "domain" {
  type        = string
  description = "Domain for the load balancer's managed certificate."
}

variable "invoker_members" {
  type        = list(string)
  description = "Who may call the service. Empty means nobody. A public API behind the load balancer needs [\"allUsers\"]; the API key and Cloud Armor then do the gatekeeping."
  default     = []
}

variable "enable_vertex_endpoint" {
  type        = bool
  description = "Placeholder for a hosted model. The API does not call it yet."
  default     = false
}
