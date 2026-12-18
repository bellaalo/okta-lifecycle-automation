resource "okta_app_oauth_api_scope" "lifecycle" {
  app_id = okta_app_oauth.lifecycle.id
  issuer = local.org_url
  # manage includes read. Do not also grant okta.users.read or okta.groups.read.
  scopes = ["okta.users.manage", "okta.groups.manage"]
}

resource "okta_app_oauth_api_scope" "certification" {
  app_id = okta_app_oauth.certification.id
  issuer = local.org_url
  scopes = ["okta.users.read", "okta.groups.read", "okta.apps.read"]
}

resource "okta_admin_role_custom" "lifecycle" {
  count       = var.assign_admin_roles ? 1 : 0
  label       = "JML Lifecycle"
  description = "Create users, edit profiles, run joiner/mover/leaver transitions, and edit group membership. No credential reset and no permanent delete."
  permissions = [
    "okta.users.read",
    "okta.users.create",
    "okta.users.userprofile.manage",
    "okta.users.lifecycle.activate",
    "okta.users.lifecycle.deactivate",
    "okta.users.lifecycle.suspend",
    "okta.users.lifecycle.unsuspend",
    "okta.users.lifecycle.clearSessions",
    "okta.users.groupMembership.manage",
    "okta.groups.read",
    "okta.groups.members.manage",
  ]
}

resource "okta_admin_role_custom" "certification" {
  count       = var.assign_admin_roles ? 1 : 0
  label       = "JML Certification"
  description = "Read users, groups, and applications for an access certification report."
  permissions = [
    "okta.users.read",
    "okta.groups.read",
    "okta.apps.read",
  ]
}

resource "okta_resource_set" "lifecycle" {
  count       = var.assign_admin_roles ? 1 : 0
  label       = "JML lifecycle users and groups"
  description = "Users and groups the lifecycle service may change."
  resources = [
    "${local.org_url}/api/v1/users",
    "${local.org_url}/api/v1/groups",
  ]
}

resource "okta_resource_set" "certification" {
  count       = var.assign_admin_roles ? 1 : 0
  label       = "JML certification read"
  description = "Users, groups, and apps the certification reader may view."
  resources = [
    "${local.org_url}/api/v1/users",
    "${local.org_url}/api/v1/groups",
    "${local.org_url}/api/v1/apps",
  ]
}

resource "okta_app_oauth_role_assignment" "lifecycle" {
  count        = var.assign_admin_roles ? 1 : 0
  client_id    = okta_app_oauth.lifecycle.client_id
  type         = "CUSTOM"
  role         = okta_admin_role_custom.lifecycle[0].id
  resource_set = okta_resource_set.lifecycle[0].id
}

resource "okta_app_oauth_role_assignment" "certification" {
  count        = var.assign_admin_roles ? 1 : 0
  client_id    = okta_app_oauth.certification.client_id
  type         = "CUSTOM"
  role         = okta_admin_role_custom.certification[0].id
  resource_set = okta_resource_set.certification[0].id
}
