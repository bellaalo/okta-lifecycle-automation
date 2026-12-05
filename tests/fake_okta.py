"""Stateful stand-in for the Okta Management API.

Group rules from the role catalog are applied when a user is ACTIVE, which is
what a real org does after profile changes and activation. The lifecycle
service itself does not add or remove those groups.
"""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, unquote

import httpx

from jml.catalog import RoleCatalog, rule_matches
from jml.models import HRRecord

_SEARCH = re.compile(r'^profile\.employeeNumber eq "([^"]*)"$')
_POPULATION = {"JML-Engineering", "JML-Finance", "JML-People", "JML-Contractors"}


def user_id(employee_number: str) -> str:
    return f"00u{employee_number}"


class FakeOkta:
    def __init__(self, catalog: RoleCatalog) -> None:
        self.catalog = catalog
        self.users: dict[str, dict] = {}
        self.groups: dict[str, dict] = {}
        self.direct: dict[str, set[str]] = {}
        self.membership: dict[str, set[str]] = {}
        self.calls: list[dict] = []
        self.fail_once: tuple[str, str] | None = None
        self._seq = 0
        self._add_group("Everyone", None, "00geveryone")
        for rule in catalog.rule_groups:
            self._add_group(rule.name, rule)
        for name in sorted(catalog.managed_group_names):
            self._add_group(name, None)

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = unquote(request.url.path)
        params = {key: request.url.params[key] for key in request.url.params}
        form = None
        payload = None
        content_type = request.headers.get("content-type", "")
        if request.content and "application/x-www-form-urlencoded" in content_type:
            parsed = parse_qs(request.content.decode())
            form = {key: values[0] for key, values in parsed.items()}
        elif request.content:
            payload = json.loads(request.content.decode())
        self.calls.append(
            {
                "method": request.method,
                "path": path,
                "params": params,
                "json": payload,
                "form": form,
                "authorization": request.headers.get("authorization", ""),
            }
        )
        if self.fail_once and request.method == self.fail_once[0] and self.fail_once[1] in path:
            self.fail_once = None
            return self._error(500, "E0000009", "Internal Server Error")
        return self._route(request.method, path, params, payload)

    def seed(self, records: dict[str, HRRecord], overrides: dict[str, dict]) -> None:
        for employee_number, spec in overrides.items():
            record = records[employee_number]
            profile = record.okta_profile(None)
            profile.update(spec.get("profile") or {})
            status = spec.get("status", "ACTIVE")
            uid = user_id(employee_number)
            if "direct" in spec:
                direct_names = spec["direct"]
            elif status == "ACTIVE":
                direct_names = list(self.catalog.groups_for_title(profile["title"]) or [])
            else:
                direct_names = []
            direct = {self.group_id(name) for name in direct_names}
            self.users[uid] = {
                "id": uid,
                "status": status,
                "profile": profile,
                "revocations": [],
            }
            self.direct[uid] = set(direct)
            self.membership[uid] = set(direct)
            for name in spec.get("extra_groups") or []:
                self.membership[uid].add(self.group_id(name))
        for employee_number in overrides:
            record = records[employee_number]
            manager = record.manager_employee_number
            if manager and user_id(manager) in self.users:
                self.users[user_id(employee_number)]["profile"]["managerId"] = user_id(manager)
            if self.users[user_id(employee_number)]["status"] == "ACTIVE":
                self.recompute(user_id(employee_number))

    def recompute(self, uid: str) -> None:
        user = self.users[uid]
        if user["status"] != "ACTIVE":
            return
        matched = set()
        for gid, group in self.groups.items():
            rule = group.get("rule")
            if rule is not None and rule_matches(rule, user["profile"]):
                matched.add(gid)
        self.membership[uid] = set(self.direct.get(uid, set())) | matched

    def group_id(self, name: str) -> str:
        for gid, group in self.groups.items():
            if group["name"] == name:
                return gid
        raise KeyError(name)

    def names_for(self, uid: str) -> set[str]:
        return {self.groups[gid]["name"] for gid in self.membership.get(uid, set())}

    def _add_group(self, name: str, rule, gid: str | None = None) -> None:
        group_id = gid or "00g" + name.replace("-", "").lower()
        self.groups[group_id] = {"id": group_id, "name": name, "rule": rule}

    def _route(self, method: str, path: str, params: dict, payload: dict | None) -> httpx.Response:
        parts = [part for part in path.split("/") if part]
        if parts == ["oauth2", "v1", "token"] and method == "POST":
            return self._json(
                200,
                {
                    "access_token": "access-token-do-not-log",
                    "expires_in": 3600,
                    "token_type": "Bearer",
                },
            )
        if parts[:2] != ["api", "v1"]:
            return self._error(404, "E0000007", f"No route for {method} {path}")
        if parts[2] == "users":
            return self._users(method, parts[3:], params, payload)
        if parts[2] == "groups":
            return self._groups(method, parts[3:], params, payload)
        return self._error(404, "E0000007", f"No route for {method} {path}")

    def _users(self, method, tail, params, payload) -> httpx.Response:
        if not tail and method == "GET":
            return self._json(200, [self._user_json(user) for user in self._search(params)])
        if not tail and method == "POST":
            return self._create(params, payload or {})
        uid = tail[0]
        user = self._lookup(uid)
        if len(tail) == 1 and method == "GET":
            if user is None:
                return self._error(404, "E0000007", "Not found")
            return self._json(200, self._user_json(user))
        if len(tail) == 1 and method == "POST":
            if user is None:
                return self._error(404, "E0000007", "Not found")
            user["profile"].update((payload or {}).get("profile") or {})
            self.recompute(user["id"])
            return self._json(200, self._user_json(user))
        if len(tail) == 2 and tail[1] == "groups" and method == "GET":
            if user is None:
                return self._error(404, "E0000007", "Not found")
            body = [self._group_json("00geveryone")]
            body.extend(
                self._group_json(gid) for gid in sorted(self.membership.get(user["id"], set()))
            )
            return self._json(200, body)
        if len(tail) == 2 and tail[1] == "appLinks" and method == "GET":
            if user is None:
                return self._error(404, "E0000007", "Not found")
            return self._json(200, self._app_links(user))
        if len(tail) == 2 and tail[1] == "sessions" and method == "DELETE":
            if user is None:
                return self._error(404, "E0000007", "Not found")
            user["revocations"].append(
                {
                    "oauthTokens": params.get("oauthTokens"),
                    "forgetDevices": params.get("forgetDevices"),
                }
            )
            return self._empty(204)
        if len(tail) == 3 and tail[1] == "lifecycle" and method == "POST":
            if user is None:
                return self._error(404, "E0000007", "Not found")
            return self._lifecycle(user, tail[2], params)
        return self._error(404, "E0000007", f"No user route {method} {tail}")

    def _groups(self, method, tail, params, payload) -> httpx.Response:
        del payload
        if not tail and method == "GET":
            query = params.get("q", "")
            rows = [
                self._group_json(group["id"])
                for group in self.groups.values()
                if group["name"].lower().startswith(query.lower())
            ]
            return self._json(200, rows)
        if len(tail) == 3 and tail[1] == "users":
            gid, uid = tail[0], tail[2]
            if gid not in self.groups or uid not in self.users:
                return self._error(404, "E0000007", "Not found")
            if method == "PUT":
                self.direct.setdefault(uid, set()).add(gid)
                self.membership.setdefault(uid, set()).add(gid)
                self.recompute(uid)
                return self._empty(204)
            if method == "DELETE":
                present = gid in self.direct.get(uid, set()) or gid in self.membership.get(
                    uid, set()
                )
                if not present:
                    return self._error(404, "E0000007", "Not found")
                self.direct.get(uid, set()).discard(gid)
                self.membership.get(uid, set()).discard(gid)
                self.recompute(uid)
                return self._empty(204)
        return self._error(404, "E0000007", f"No group route {method} {tail}")

    def _create(self, params, payload) -> httpx.Response:
        profile = dict(payload.get("profile") or {})
        login = profile.get("login")
        if any(user["profile"].get("login") == login for user in self.users.values()):
            return self._error(
                400,
                "E0000001",
                "Api validation failed: login",
                ["login: An object with this field already exists in the current organization"],
            )
        status = "ACTIVE" if params.get("activate", "true") == "true" else "STAGED"
        uid = user_id(profile["employeeNumber"])
        user = {"id": uid, "status": status, "profile": profile, "revocations": []}
        self.users[uid] = user
        self.direct[uid] = set()
        self.membership[uid] = set()
        self.recompute(uid)
        return self._json(200, self._user_json(user))

    def _lifecycle(self, user: dict, action: str, params: dict) -> httpx.Response:
        status = user["status"]
        if action == "activate":
            if status not in {"STAGED", "DEPROVISIONED"}:
                return self._error(400, "E0000001", "Activation not allowed")
            user["status"] = "ACTIVE"
            self.recompute(user["id"])
            return self._json(
                200,
                {
                    "activationToken": "ACTIVATION-TOKEN-SHOULD-NOT-LEAK",
                    "activationUrl": (
                        "https://dev-123456.okta.com/tokens/ACTIVATION-TOKEN-SHOULD-NOT-LEAK/verify"
                    ),
                },
            )
        if action == "suspend":
            if status != "ACTIVE":
                return self._error(400, "E0000001", "Suspend requires ACTIVE")
            user["status"] = "SUSPENDED"
            return self._empty(200)
        if action == "unsuspend":
            if status != "SUSPENDED":
                return self._error(400, "E0000001", "Unsuspend requires SUSPENDED")
            user["status"] = "ACTIVE"
            self.recompute(user["id"])
            return self._empty(200)
        if action == "deactivate":
            if status == "DEPROVISIONED":
                return self._error(400, "E0000001", "Already deprovisioned")
            user["status"] = "DEPROVISIONED"
            return self._empty(200)
        return self._error(404, "E0000007", f"Unknown lifecycle action {action}")

    def _search(self, params: dict) -> list[dict]:
        search = params.get("search")
        if not search:
            return list(self.users.values())
        match = _SEARCH.fullmatch(search)
        if not match:
            return []
        employee_number = match.group(1)
        return [
            user
            for user in self.users.values()
            if user["profile"].get("employeeNumber") == employee_number
        ]

    def _lookup(self, key: str) -> dict | None:
        if key in self.users:
            return self.users[key]
        for user in self.users.values():
            if user["profile"].get("login") == key:
                return user
        return None

    def _app_links(self, user: dict) -> list[dict]:
        if user["status"] != "ACTIVE":
            return []
        names = self.names_for(user["id"])
        if not names & _POPULATION:
            return []
        return [
            {
                "id": "0lnexpense",
                "label": "JML Expense Tool",
                "appName": "oidc_client",
                "appInstanceId": "0oaexpense",
            }
        ]

    def _user_json(self, user: dict) -> dict:
        return {"id": user["id"], "status": user["status"], "profile": dict(user["profile"])}

    def _group_json(self, gid: str) -> dict:
        group = self.groups[gid]
        return {
            "id": gid,
            "type": "OKTA_GROUP",
            "profile": {"name": group["name"], "description": group["name"]},
        }

    def _json(self, status: int, body) -> httpx.Response:
        return self._empty(status, json.dumps(body).encode(), "application/json")

    def _error(self, status: int, code: str, summary: str, causes: list[str] | None = None):
        return self._json(
            status,
            {
                "errorCode": code,
                "errorSummary": summary,
                "errorCauses": [{"errorSummary": cause} for cause in causes or []],
            },
        )

    def _empty(self, status: int, content: bytes = b"", content_type: str | None = None):
        self._seq += 1
        headers = {
            "x-rate-limit-limit": "600",
            "x-rate-limit-remaining": "500",
            "x-rate-limit-reset": "1893456000",
            "x-okta-request-id": f"req{self._seq}",
        }
        if content_type:
            headers["content-type"] = content_type
        return httpx.Response(status, content=content, headers=headers)
