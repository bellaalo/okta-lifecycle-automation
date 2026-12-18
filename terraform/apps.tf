resource "okta_app_oauth" "lifecycle" {
  label                      = "JML Lifecycle Service"
  type                       = "service"
  status                     = "ACTIVE"
  grant_types                = ["client_credentials"]
  response_types             = ["token"]
  token_endpoint_auth_method = "private_key_jwt"
  omit_secret                = true
  hide_web                   = true
  hide_ios                   = true
  admin_note                 = local.note

  jwks {
    kty = "RSA"
    kid = "jml-lifecycle-signing"
    use = "sig"
    e   = var.service_public_jwk_e
    n   = var.service_public_jwk_n
  }
}

resource "okta_app_oauth" "certification" {
  label                      = "JML Certification Reader"
  type                       = "service"
  status                     = "ACTIVE"
  grant_types                = ["client_credentials"]
  response_types             = ["token"]
  token_endpoint_auth_method = "private_key_jwt"
  omit_secret                = true
  hide_web                   = true
  hide_ios                   = true
  admin_note                 = "${local.note} Read scopes only."

  jwks {
    kty = "RSA"
    kid = "jml-certification-signing"
    use = "sig"
    e   = var.service_public_jwk_e
    n   = var.service_public_jwk_n
  }
}

resource "okta_app_oauth" "expense" {
  label                      = "JML Expense Tool"
  type                       = "web"
  status                     = "ACTIVE"
  grant_types                = ["authorization_code"]
  response_types             = ["code"]
  redirect_uris              = ["https://expense.example.test/oauth/callback"]
  post_logout_redirect_uris  = ["https://expense.example.test/"]
  token_endpoint_auth_method = "client_secret_basic"
  pkce_required              = true
  omit_secret                = true
  admin_note                 = local.note
  authentication_policy      = one(okta_app_signon_policy.expense[*].id)
}

resource "okta_app_group_assignment" "expense" {
  for_each = local.population_groups
  app_id   = okta_app_oauth.expense.id
  group_id = okta_group.this[each.key].id
}
