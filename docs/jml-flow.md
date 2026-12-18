# Joiner, mover, and leaver flow

This is a reference for an Okta **developer org**. The HR feed is the source of truth for employment. Terraform group rules own department groups. The Python service owns the account lifecycle and a short list of direct app-role groups.

## Flow

```mermaid
flowchart TD
  hr[HR feed CSV or JSON]
  hash{Content hash already applied?}
  find[GET user by employeeNumber]
  join[Joiner: POST user with activate false]
  move[Mover: POST changed profile attributes]
  direct[Reconcile direct app-role groups]
  activate[POST lifecycle activate sendEmail false]
  leave[Leave: DELETE sessions then POST suspend]
  term[Leaver: DELETE sessions, POST suspend, POST deactivate]
  rules[Okta group rules re-evaluate]
  apps[App assignment from population groups]
  hook[Event hook user.lifecycle.deactivate]
  scim[Downstream SCIM PATCH active false]
  cert[Access certification report]

  hr --> hash
  hash -->|yes| skip[Audit skip]
  hash -->|no| find
  find -->|ACTIVE and no account| join
  find -->|ACTIVE and account exists| move
  find -->|LEAVE| leave
  find -->|TERMINATED| term
  join --> direct
  move --> direct
  direct --> activate
  activate --> rules
  move --> rules
  rules --> apps
  term --> hook
  hook --> scim
  hr --> cert
  apps --> cert
```

## Leaver order

Deactivation is asynchronous and, per Okta, deprovisions application assignments. Suspension is synchronous and blocks sign-in while that finishes. OAuth tokens are revoked explicitly because suspension is not a substitute for `oauthTokens=true`.

```mermaid
sequenceDiagram
  participant HR as HR feed
  participant JML as JML service
  participant Okta as Okta
  participant App as Downstream app
  HR->>JML: employmentStatus TERMINATED
  JML->>Okta: DELETE /api/v1/users/{id}/sessions?oauthTokens=true
  JML->>Okta: POST /lifecycle/suspend
  JML->>Okta: POST /lifecycle/deactivate?sendEmail=false
  Okta-->>App: SCIM PATCH active false
  Okta-->>JML: event hook user.lifecycle.deactivate
```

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
