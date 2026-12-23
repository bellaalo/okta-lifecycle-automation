# SCIM 2.0 notes for the downstream app

Okta recommends SCIM 2.0 for new provisioning integrations. The stub in `src/jml/scim/server.py` shows the requests a downstream app actually has to answer. It keeps users in memory and is not a production SCIM server.

Official references, checked 2026-12-05:

- [Okta and SCIM Version 2.0](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20)
- [SCIM integration concepts](https://developer.okta.com/docs/concepts/scim/faqs/)
- [Build your SCIM API service](https://developer.okta.com/docs/guides/scim-provisioning-integration-prepare/main/)

## What Okta calls

Okta does not use `/ServiceProviderConfig` to decide how to provision. The stub still serves it, because it is the standard discovery document and it declares `patch.supported: true`.

The calls that matter:

1. `GET /scim/v2/Users?filter=userName eq "{userName}"&startIndex=1&count=100`

   The filter is an equality match on `userName`. Okta uses it to decide whether to create or update. An unknown user is an HTTP 200 with `totalResults` of `0` and an empty `Resources` array, not a 404. `totalResults`, `startIndex`, and `itemsPerPage` are JSON numbers.

2. `POST /scim/v2/Users`

   Return 201, the user, and a `Location` header. `id` is the app's id. Okta stores it and sends it back on later calls. `userName` must be unique.

3. `PUT /scim/v2/Users/{id}` or `PATCH /scim/v2/Users/{id}`

   Integrations created in the App Integration Wizard send `PUT`. OIN-style integrations send `PATCH` for activate, deactivate, and password sync, and `PUT` for other profile updates. The stub accepts both. A `PATCH` response may be the user or `204`.

4. Deactivate is a patch, not a delete:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [{ "op": "replace", "value": { "active": false } }]
}
```

   `active` has to be a real boolean the app enforces. Okta does not `DELETE` users. The stub implements `DELETE` only so the difference is visible in tests.

Group push, when enabled, uses `/Groups`. Okta adds a member with `op: add` and `path: members`, and removes one with `op: remove` and a path like `members[value eq "{id}"]`.

## Authentication

Okta calls the app with the bearer token configured on the provisioning connection. The stub compares `Authorization: Bearer <token>` with `hmac.compare_digest` and answers 401 with a SCIM error body (`urn:ietf:params:scim:api:messages:2.0:Error`) when it does not match. The token is a demo secret from `SCIM_BEARER_TOKEN`.

## How this relates to joiner, mover, and leaver

![SCIM 2.0 downstream provisioning for the developer-org stub](diagrams/scim-provisioning.png)

[Editable draw.io source](diagrams/scim-provisioning.drawio)

The JML service writes the Okta user and Okta groups. It does not call the downstream app. When the expense app is assigned through a population group, Okta's provisioning feature is what calls SCIM:

- Joiner activation assigns the app, and Okta creates the SCIM user.
- A mover that changes groups pushes the group membership if group push is on.
- Deactivate in Okta sends `active: false` after the lifecycle operation in the leaver sequence in [jml-flow.md](jml-flow.md).

Terraform in this repo creates the OIDC app and the group assignment. It does not create a SCIM provisioning connector. That connector is an Okta app integration (OIN or the App Integration Wizard) pointed at this stub's URL, and the provider does not model that connector as a first-class resource here.

Run the stub from the repository root:

```bash
export SCIM_BEARER_TOKEN="$(openssl rand -hex 32)"
jml scim --host 127.0.0.1 --port 8081
```

It listens on localhost only. The `X-JML-Reference: developer-org-demo` response header marks every response as part of this reference.
