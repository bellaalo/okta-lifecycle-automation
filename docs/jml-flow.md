# Joiner, mover, and leaver flow

This is a reference for an Okta **developer org**. The HR feed is the source of truth for employment. Terraform group rules own department groups. The Python service owns the account lifecycle and a short list of direct app-role groups.

## Flow

![Joiner, mover, and leaver lifecycle flow](diagrams/jml-lifecycle.png)

[Editable draw.io source](diagrams/jml-lifecycle.drawio)

## Leaver order

Deactivation is asynchronous and, per Okta, deprovisions application assignments. Suspension is synchronous and blocks sign-in while that finishes. OAuth tokens are revoked explicitly because suspension is not a substitute for `oauthTokens=true`.

![Leaver sequence: revoke sessions, suspend, then deactivate](diagrams/leaver-sequence.png)

[Editable draw.io source](diagrams/leaver-sequence.drawio)

The event hook and the SCIM stub are independent. The JML service does not call either one. A SCIM `PATCH active false` happens only if a provisioning connector is configured. This repository's Terraform does not create that connector.

Leave of absence stops after the session revoke and suspend. `forgetDevices` stays false so a returning person keeps remembered factors. Termination sets `forgetDevices=true`.

A `LEAVE` row for someone who has never had an Okta account is audited and skipped. The service does not create an account just to suspend it.

## What each layer owns

| Decision | Owner |
| --- | --- |
| Employment status | HR feed |
| Department groups such as `JML-Engineering` | Terraform `okta_group_rule` |
| App-role groups such as `JML-Engineering-App` | JML service, from `config/role_catalog.json` |
| Password, authenticator, and app sign-on policy | Terraform |
| Downstream account inside an app | SCIM stub, or the event hook example |
| Review evidence | `jml certify` |

Group rules add and remove their own members when the profile changes. The service does not also add or remove those groups, or the two writers will fight. Direct groups are only the names in `managedGroupNames`. An unknown title fails the row and removes nothing, so a catalog typo cannot strip access and then get frozen by the idempotency ledger.
