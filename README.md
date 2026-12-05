# Okta joiner, mover, and leaver reference

**This is a reference demo for an Okta developer org.** It is not an Okta product, it is not production automation, and the people in `samples/hr-feed/` are fictional. Do not point it at a production org, and do not replace the `@example.com` addresses with real employees.

The project shows how an IAM engineer usually splits **joiner / mover / leaver** work:

- **Terraform** (`okta/okta` provider `~> 8.0`) creates groups, group rules, the lifecycle and certification service apps, the sample OIDC app, and password, authenticator, and sign-on policies.
- **Python** applies an HR feed to the [Okta Management API](https://developer.okta.com/docs/api/openapi/okta-management/guides/overview): create and activate, change profile and direct group membership, and suspend, deactivate, and revoke sessions.
- An **event hook** receiver and a **SCIM 2.0** stub show the two ways a downstream app hears about the same lifecycle.
- An **access certification** report compares the feed with Okta. It is evidence for a reviewer, not Okta Identity Governance.

Behavior below was checked against Okta's public docs on **2026-12-05**. Tests talk to an in-process fake of those APIs. They do not call Okta.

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
```

The same picture is walked through in [docs/jml-flow.md](docs/jml-flow.md). SCIM request shapes are in [docs/scim.md](docs/scim.md).

## Layout

| Path | What it is |
| --- | --- |
| `terraform/` | Groups, group rules, apps, OAuth scopes, custom admin roles, policies |
| `src/jml/` | Client, lifecycle, certification, event hook, SCIM stub |
| `config/role_catalog.json` | Direct groups the service may add and remove |
| `samples/hr-feed/` | Fictional CSV and JSON feed |
| `docs/` | Flow and SCIM notes |
| `.github/workflows/ci.yml` | Ruff, pytest, `terraform fmt`, `terraform validate` |

## Lifecycle

`employeeNumber` is the correlation key. It is a default attribute on the Okta user profile, so this demo does not add a custom attribute. The service refuses an employee number that could break out of the search expression `profile.employeeNumber eq "..."`.

| HR status | What the service does |
| --- | --- |
| `ACTIVE`, no user | `POST /api/v1/users?activate=false`, assign direct groups, then `POST /lifecycle/activate?sendEmail=false` |
| `ACTIVE`, `STAGED` | Update profile, reconcile groups, activate |
| `ACTIVE`, `DEPROVISIONED` | Rehire. Profile write is attempted before activate and required after it, because Okta ignores updates to a deactivated profile unless the org has turned that setting on |
| `ACTIVE`, `SUSPENDED` | `POST /lifecycle/unsuspend`, then the mover path |
| `ACTIVE`, already `ACTIVE` | Partial profile update and group reconcile |
| `LEAVE` | `DELETE /sessions?oauthTokens=true&forgetDevices=false`, then suspend if the user is `ACTIVE` |
| `TERMINATED` | Revoke sessions with `oauthTokens=true&forgetDevices=true`, suspend if `ACTIVE`, then deactivate with `sendEmail=false` |

Suspend is only called for `ACTIVE` users. Okta rejects it otherwise. Deactivate is not called when the user is already `DEPROVISIONED`. A terminate row for someone who was never created is an audit line, not a create.

`POST /api/v1/users/{id}` is a partial update. `PUT` would replace the profile and can clear attributes that were not sent. Credentials are never sent. Locked-out users are not unlocked.

### Groups

Department groups are **group rules**. When `department` or `userType` changes, Okta adds or removes those memberships. The service does not write them.

Direct groups in the role catalog are the exception list: app roles and `JML-Privileged-Access`, which should not be an expression. On a known title the service makes membership of those groups match the catalog and leaves every other group alone, including `Everyone` and the rule-managed groups. An unknown title fails that person and deletes nothing.

The sample feed covers a new hire, an unchanged engineer, a promotion, a department transfer, a contractor, a leave, a termination, and a rehire.

### Idempotency, rate limits, audit

A row is skipped when its SHA-256 content hash matches the last **successful** apply in `.audit/ledger.json`. The hash covers the HR attributes, not `recordVersion`, so a version bump with no data change does not call Okta. The ledger is written only after every call for that person succeeds. `--ignore-ledger` is the full reconcile: the hash will not notice a manager who appeared later, or a change made in the Admin Console.

On `429` the client waits until `X-Rate-Limit-Reset` (or `Retry-After`), with a small jitter and a 60 second cap, and tries again. If `X-Rate-Limit-Remaining` drops to the low watermark it waits before the next call. A concurrent-limit `429` reports limit and remaining as `0`; the reset value is only a suggestion, and the client still waits. Other `5xx` responses fail the row. The next run retries it. The client does not follow redirects.

The audit log is one JSON object per line. It records the action, outcome, employee number, login, Okta user id, and `x-okta-request-id`. Activation tokens, API tokens, and private keys are stripped. Treat the file as personal data anyway.

## Security

### OAuth service app, not an SSWS token

[Okta's Management API overview](https://developer.okta.com/docs/api/openapi/okta-management/guides/overview) says API keys are not scoped and have the access of the administrator who created them, and it recommends a scoped OAuth 2.0 access token. The [service-app setup guide](https://developer.okta.com/docs/guides/set-up-oauth-api/main/) requires `private_key_jwt` (or `spiffe_jwt`) on the org authorization server. A client id and secret is not accepted for this grant.

Use two service apps, created by Terraform:

| App | Scopes | Admin role |
| --- | --- | --- |
| JML Lifecycle Service | `okta.users.manage`, `okta.groups.manage` | Custom role: create, profile edit, activate, deactivate, suspend, unsuspend, clear sessions, group membership. No credential reset. No permanent delete |
| JML Certification Reader | `okta.users.read`, `okta.groups.read`, `okta.apps.read` | Custom role with those three read permissions |

A `manage` scope already includes read. Requesting `okta.users.read` next to `okta.users.manage` adds nothing. Scopes are not enough on their own: the access token is also limited by the admin role on the service app. The custom role is limited with a resource set to `/api/v1/users` and `/api/v1/groups` (and `/api/v1/apps` for the reader).

`OKTA_AUTH_MODE=ssws` exists so a developer org can be tried before that OAuth app exists. The CLI prints a warning. Do not use an SSWS token for anything you would be willing to call production. Tokens inherit the creator, expire after 30 days without use, and cannot be narrowed with scopes. Prefer `OKTA_PRIVATE_KEY_FILE` (mode `0600`) over putting a PEM in the environment.

The public JWK checked into Terraform is a **sample modulus**. The private key that produced it was discarded and cannot mint tokens. Generate a new key per app and per org. Do not commit private keys or `terraform.tfstate`.

### Other boundaries

- Default feed parsing allows only `@example.com`, `@example.org`, and `@example.net`. `--allow-external-domains` turns that off. It is there so the sample cannot be pointed at a real directory by accident.
- `sendEmail` is false on activate and deactivate. With `sendEmail=false`, activate can return an `activationToken`. The client drops the body so the token cannot reach the audit log. You are responsible for any mail Okta sends if you change that.
- Deactivate is destructive. Okta deprovisions app assignments, and a downstream app may delete data. The audit line says so.
- `DELETE /api/v1/users/{id}/sessions` clears Okta sessions and, with `oauthTokens=true`, refresh and access tokens. Okta documents that it does **not** clear sessions the web or native apps created for themselves. Close those in the app, which is what the SCIM `active: false` patch is for.
- The event hook checks `Authorization` with a constant-time compare, including on the one-time verification GET, and it does not write request lines to stderr. Okta's [hooks best practices](https://developer.okta.com/docs/guides/hooks-best-practices/) say to answer `200` or `204` quickly. This demo only writes an audit line. A receiver that calls another system should acknowledge first and queue the work. Verification times out at about three seconds and is retried once.
- The SCIM stub listens on `127.0.0.1` and refuses to start without `SCIM_BEARER_TOKEN`.
- Terraform state will contain resource ids. `omit_secret = true` keeps generated OAuth client secrets out of state. Use a remote encrypted backend before any apply outside a sandbox. The committed config has no backend so `terraform validate` does not need credentials.

## API map

| Action | Request | Scope |
| --- | --- | --- |
| Create, staged | `POST /api/v1/users?activate=false` | `okta.users.manage` |
| Activate | `POST /api/v1/users/{id}/lifecycle/activate?sendEmail=false` | `okta.users.manage` |
| Partial update | `POST /api/v1/users/{id}` | `okta.users.manage` |
| Suspend | `POST /api/v1/users/{id}/lifecycle/suspend` | `okta.users.manage` |
| Unsuspend | `POST /api/v1/users/{id}/lifecycle/unsuspend` | `okta.users.manage` |
| Deactivate | `POST /api/v1/users/{id}/lifecycle/deactivate?sendEmail=false` | `okta.users.manage` |
| Revoke sessions | `DELETE /api/v1/users/{id}/sessions?oauthTokens=true` | `okta.users.manage` |
| Add to group | `PUT /api/v1/groups/{groupId}/users/{userId}` | `okta.groups.manage` |
| Remove from group | `DELETE /api/v1/groups/{groupId}/users/{userId}` | `okta.groups.manage` |
| Find by employee number | `GET /api/v1/users?search=profile.employeeNumber eq "..."` | `okta.users.read` or `.manage` |
| Memberships | `GET /api/v1/users/{id}/groups` | `okta.users.read` or `okta.groups.read` |
| App links | `GET /api/v1/users/{id}/appLinks` | `okta.users.read` |
| Access token | `POST {org}/oauth2/v1/token` | client credentials, `private_key_jwt` |

Operation pages: [create user](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/user/other/createuser), [activate](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/userlifecycle/other/activateuser), [suspend](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/userlifecycle/other/suspenduser), [deactivate](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/userlifecycle/other/deactivateuser), [revoke sessions](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/usersessions/other/revokeusersessions). Rate-limit headers are documented in [Monitor and troubleshoot rate limits](https://developer.okta.com/docs/reference/rl-best-practices/).

The JWT claims are `iss` and `sub` = client id, `aud` = `https://{domain}/oauth2/v1/token`, and `exp` five minutes out (Okta's maximum is one hour).

## Terraform

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
# fill in the developer org and the Terraform service app key
terraform init
terraform plan
```

`identity_engine` defaults to true and creates an `okta_app_signon_policy` for the expense app (password plus a possession factor, catch-all deny). Classic orgs should set it to false; they get `okta_policy_signon` instead. `assign_admin_roles` defaults to true and needs the custom admin role feature. Set it to false to create apps and scope grants only.

The provider block is OAuth: `client_id`, `private_key`, `private_key_id`, and `scopes`. That key belongs to the **Terraform** service app, which is a different app from the JML apps this stack creates. An SSWS `api_token` is intentionally not wired. Bootstrap the Terraform app once in the Admin Console (or a throwaway token you revoke), grant it the scopes in `terraform_api_scopes`, and then stop using the token.

Policies in the stack:

- Password policy on the four population groups: length 16, mixed classes, dictionary check, history 8, 90-day age, lockout at 5.
- Identity Engine authenticator policy: password and Okta Verify required. Classic equivalent uses OTP.
- Expense app sign-on policy: password and possession, re-authentication every 12 hours.

Group rule expressions match `config/role_catalog.json`. A test fails if a catalog group name disappears from Terraform.

## Run the demo

Python 3.11 or newer.

```bash
pip install -e ".[dev]"
pytest
ruff check src tests
```

Against a developer org, from the repository root, after `terraform apply` and a key that matches the lifecycle app's public JWK:

```bash
export OKTA_ORG_URL=https://dev-123456.okta.com
export OKTA_AUTH_MODE=oauth
export OKTA_CLIENT_ID=0oa...
export OKTA_PRIVATE_KEY_FILE=/path/to/lifecycle-pkcs8.pem
export OKTA_PRIVATE_KEY_KID=jml-lifecycle-signing

jml run --feed samples/hr-feed/employees.json --dry-run
jml run --feed samples/hr-feed/employees.json --audit-log .audit/jml.jsonl
jml certify --feed samples/hr-feed/employees.json --output reports/certification.csv
```

`jml certify` exits 1 when any row is high or critical. `--no-strict` prints the report and exits 0. Certification warns if `OKTA_SCOPES` contains a `manage` scope. Point `OKTA_CLIENT_ID` at the certification app for that command.

```bash
export OKTA_EVENT_HOOK_AUTH='replace-with-a-long-random-header-value'
jml event-hook --host 127.0.0.1 --port 8080
```

In Workflow > Event Hooks, set the authentication field to `Authorization` and the secret to that same full header value. Subscribe to `user.lifecycle.create`, `activate`, `suspend`, `unsuspend`, `deactivate`, and the group membership add and remove events. The verification GET must echo `x-okta-verification-challenge` as `{"verification":"..."}`. See [Event hooks](https://developer.okta.com/docs/concepts/event-hooks/).

```bash
export SCIM_BEARER_TOKEN="$(openssl rand -hex 32)"
jml scim --host 127.0.0.1 --port 8081
```

## Design choices

- **Rules for populations, the service for exceptions.** Most movers should be a profile write. Okta already knows how to re-evaluate `user.department == "Finance"`. The service only reconciles groups that are not a pure profile expression.
- **Stage, then activate.** Group reconciliation runs at activation. Direct app-role groups are written first so both paths are in place when the account becomes usable. `activate` defaults to true in Okta; the client sends `false` on create so that order is real.
- **Suspend, then deactivate, and revoke tokens first.** Deactivation is async and destructive. Suspension blocks sign-in immediately. The session API is what revokes OAuth tokens.
- **Two apps and two roles.** The job that can deactivate users should not be the job that only builds a report.
- **Content-hash ledger, not a blind retry of POST.** A lost response is fixed on the next run by reading Okta, not by repeating a create that might have succeeded.
- **Certification is a report.** Okta Identity Governance has its own access-certification product and the permission `okta.governance.accessCertifications.manage`. This script does not call it. Reviewers get a CSV or JSON file with status, groups, app labels, and a severity.
- **The downstream app is an example.** The OIDC "JML Expense Tool" is assigned to the population groups. Provisioning into that app is the SCIM stub. Terraform does not pretend to be a SCIM connector.

## Tests and CI

`pytest` covers the sample feed (including a second run that makes no HTTP calls), a failed group write that is retried, dry-run, rate-limit wait, private-key JWT claims, the event hook verification handshake, and the SCIM filter / create / deactivate patch. GitHub Actions also runs `ruff` and `terraform init -backend=false && terraform validate`.

## License

MIT. See [LICENSE](LICENSE).
