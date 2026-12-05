variable "okta_org_name" {
  type        = string
  description = "Okta org subdomain, for example dev-123456. Use a developer org."
}

variable "okta_base_url" {
  type        = string
  description = "Okta domain suffix: okta.com, oktapreview.com, or okta-emea.com."
  default     = "okta.com"
}

variable "okta_client_id" {
  type        = string
  description = "Client id of the service app Terraform itself uses. This is not the JML lifecycle app."
}

variable "okta_private_key" {
  type        = string
  sensitive   = true
  description = "PKCS#8 PEM for the Terraform service app. Supply it from a secrets manager. Never commit it."
}

variable "okta_private_key_id" {
  type        = string
  description = "Key id (kid) for the Terraform service app signing key."
  default     = "terraform-okta-provider"
}

variable "terraform_api_scopes" {
  type        = set(string)
  description = "Scopes granted to the service app that runs Terraform. manage scopes already include read."
  default = [
    "okta.apps.manage",
    "okta.groups.manage",
    "okta.policies.manage",
    "okta.roles.manage",
    "okta.schemas.read",
  ]
}

variable "identity_engine" {
  type        = bool
  description = "Manage an Okta Identity Engine app authentication policy. Classic orgs do not support okta_app_signon_policy."
  default     = true
}

variable "assign_admin_roles" {
  type        = bool
  description = "Assign least-privilege custom admin roles. Requires the custom admin role feature. Set false to create the apps and OAuth scopes only."
  default     = true
}

variable "service_public_jwk_n" {
  type        = string
  description = "RSA public modulus of the key the JML apps will use for private_key_jwt. The matching private key is not in this repository. Replace this sample before any real use."

  # Public modulus only. The private key that produced it was deleted and cannot authenticate.
  default = "yJ5HuudMSSwYcXF4Nzsis-TidwQrTGyN7McBPzlLLtyMgYghdBGv7MbsGkAIcocRbzt3sKlYZqOMdhQjNjdzi_m3hpseep3LtE8k-JMyMmDewKF9RbKVGO_5GYOqbf3qw0uU3KNUSCMMRysfbWsB6ayotzsqEYXcMhZcZGYw_RBc46acH_PiTG8U-4IV81g8nIgScgfl_4bK7nFNcdg5t06zmVkFpv_sXHj9viO183wZ5WAC564acysq8naac-inR2aF6_Kk__cZBAZkyrV_tJdNCT9rdP_AqoLgIt-OOpNF2ZFxReazDFCme5JDD73yCoEUBVP0auyEzoLUub7yTQ"
}

variable "service_public_jwk_e" {
  type        = string
  description = "RSA public exponent for service_public_jwk_n, base64url."
  default     = "AQAB"
}
