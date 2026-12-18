locals {
  population_group_ids = [for key in local.population_groups : okta_group.this[key].id]
}

resource "okta_policy_password" "workforce" {
  name                          = "JML Workforce Password"
  description                   = "Reference password policy for the JML demo. Developer org only."
  status                        = "ACTIVE"
  auth_provider                 = "OKTA"
  groups_included               = local.population_group_ids
  password_min_length           = 16
  password_min_lowercase        = 1
  password_min_uppercase        = 1
  password_min_number           = 1
  password_min_symbol           = 1
  password_exclude_username     = true
  password_exclude_first_name   = true
  password_exclude_last_name    = true
  password_dictionary_lookup    = true
  password_history_count        = 8
  password_max_age_days         = 90
  password_expire_warn_days     = 7
  password_min_age_minutes      = 60
  password_max_lockout_attempts = 5
  password_auto_unlock_minutes  = 30
  email_recovery                = "ACTIVE"
  sms_recovery                  = "INACTIVE"
  question_recovery             = "INACTIVE"
  call_recovery                 = "INACTIVE"
}

resource "okta_policy_mfa" "workforce" {
  count       = var.identity_engine ? 1 : 0
  name        = "JML Workforce Authenticators"
  description = "Identity Engine authenticator enrollment for the JML demo."
  status      = "ACTIVE"
  is_oie      = true

  okta_password = {
    enroll = "REQUIRED"
  }

  okta_verify = {
    enroll = "REQUIRED"
  }

  groups_included = local.population_group_ids
}

resource "okta_policy_mfa" "workforce_classic" {
  count       = var.identity_engine ? 0 : 1
  name        = "JML Workforce Factors"
  description = "Classic Engine factor enrollment for the JML demo."
  status      = "ACTIVE"
  is_oie      = false

  okta_password = {
    enroll = "REQUIRED"
  }

  okta_otp = {
    enroll = "REQUIRED"
  }

  groups_included = local.population_group_ids
}

resource "okta_app_signon_policy" "expense" {
  count       = var.identity_engine ? 1 : 0
  name        = "JML Expense Tool"
  description = "Require a password and a possession factor for the expense app."
  catch_all   = false
}

resource "okta_app_signon_policy_rule" "expense" {
  count                       = var.identity_engine ? 1 : 0
  policy_id                   = okta_app_signon_policy.expense[0].id
  name                        = "Password plus possession"
  access                      = "ALLOW"
  status                      = "ACTIVE"
  priority                    = 1
  re_authentication_frequency = "PT12H"
  constraints = [
    jsonencode({
      knowledge = {
        types = ["password"]
      }
      possession = {
        userPresence = "REQUIRED"
      }
    }),
  ]
}

resource "okta_policy_signon" "privileged" {
  count           = var.identity_engine ? 0 : 1
  name            = "JML Privileged Sign-On"
  description     = "Classic Engine sign-on policy for the privileged access group."
  status          = "ACTIVE"
  groups_included = [okta_group.this["privileged"].id]
}

resource "okta_policy_rule_signon" "privileged" {
  count              = var.identity_engine ? 0 : 1
  policy_id          = okta_policy_signon.privileged[0].id
  name               = "Require MFA"
  status             = "ACTIVE"
  access             = "ALLOW"
  mfa_required       = true
  mfa_prompt         = "SESSION"
  session_idle       = 120
  session_lifetime   = 480
  session_persistent = false
  network_connection = "ANYWHERE"
}
