provider "okta" {
  org_name       = var.okta_org_name
  base_url       = var.okta_base_url
  client_id      = var.okta_client_id
  private_key    = var.okta_private_key
  private_key_id = var.okta_private_key_id
  scopes         = var.terraform_api_scopes
}

locals {
  org_url = "https://${var.okta_org_name}.${var.okta_base_url}"
  note    = "Reference demo for a developer org. Do not apply this stack to production."

  population_groups = toset([
    "engineering",
    "finance",
    "people",
    "contractors",
  ])
}
