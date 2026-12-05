output "org_url" {
  value = local.org_url
}

output "lifecycle_client_id" {
  value = okta_app_oauth.lifecycle.client_id
}

output "certification_client_id" {
  value = okta_app_oauth.certification.client_id
}

output "expense_app_id" {
  value = okta_app_oauth.expense.id
}

output "group_ids" {
  value = { for key, group in okta_group.this : key => group.id }
}
