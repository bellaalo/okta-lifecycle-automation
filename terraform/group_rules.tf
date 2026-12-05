resource "okta_group_rule" "engineering" {
  name              = "JML rule Engineering staff"
  status            = "ACTIVE"
  group_assignments = [okta_group.this["engineering"].id]
  expression_type   = "urn:okta:expression:1.0"
  expression_value  = "user.department == \"Engineering\" && user.userType == \"Employee\""
}

resource "okta_group_rule" "finance" {
  name              = "JML rule Finance"
  status            = "ACTIVE"
  group_assignments = [okta_group.this["finance"].id]
  expression_type   = "urn:okta:expression:1.0"
  expression_value  = "user.department == \"Finance\""
}

resource "okta_group_rule" "people" {
  name              = "JML rule People"
  status            = "ACTIVE"
  group_assignments = [okta_group.this["people"].id]
  expression_type   = "urn:okta:expression:1.0"
  expression_value  = "user.department == \"People\""
}

resource "okta_group_rule" "contractors" {
  name              = "JML rule Contractors"
  status            = "ACTIVE"
  group_assignments = [okta_group.this["contractors"].id]
  expression_type   = "urn:okta:expression:1.0"
  expression_value  = "user.userType == \"Contractor\""
}
