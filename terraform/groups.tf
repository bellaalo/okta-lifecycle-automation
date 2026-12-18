locals {
  groups = {
    engineering = {
      name        = "JML-Engineering"
      description = "Rule-managed. Employees whose department is Engineering. Developer-org demo."
    }
    finance = {
      name        = "JML-Finance"
      description = "Rule-managed. Users whose department is Finance. Developer-org demo."
    }
    people = {
      name        = "JML-People"
      description = "Rule-managed. Users whose department is People. Developer-org demo."
    }
    contractors = {
      name        = "JML-Contractors"
      description = "Rule-managed. Users whose userType is Contractor. Developer-org demo."
    }
    engineering_app = {
      name        = "JML-Engineering-App"
      description = "Direct app-role group reconciled by the JML service. Developer-org demo."
    }
    engineering_approvers = {
      name        = "JML-Engineering-Approvers"
      description = "Direct app-role group for engineering managers. Developer-org demo."
    }
    finance_app = {
      name        = "JML-Finance-App"
      description = "Direct app-role group reconciled by the JML service. Developer-org demo."
    }
    people_app = {
      name        = "JML-People-App"
      description = "Direct app-role group reconciled by the JML service. Developer-org demo."
    }
    privileged = {
      name        = "JML-Privileged-Access"
      description = "Direct privileged group. No group rule. Membership comes from the role catalog."
    }
  }
}

resource "okta_group" "this" {
  for_each    = local.groups
  name        = each.value.name
  description = each.value.description
}
