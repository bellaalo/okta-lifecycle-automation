"""In-memory SCIM 2.0 stub for a downstream app.

Okta provisions a user by searching ``userName eq "..."``, creating the user
when the filter is empty, and later PATCHing ``active`` to false. That last
call is how a deactivated Okta user is deprovisioned in the app. Okta does
not DELETE user objects.

The stub also accepts a small group-membership PATCH so the same server can
show group push. It is not a full SCIM implementation and it keeps users in
process memory.

See docs/scim.md and https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20
"""

from __future__ import annotations

import hmac
import json
import re
import threading
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
_LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
_ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
_ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
_FILTER = re.compile(r'^userName eq "([^"\\]*)"$')
_MEMBER_REMOVE = re.compile(r'^members\[value eq "([^"\\]+)"\]$')


class ScimApp:
    def __init__(
        self, bearer_token: str, base_url: str = "https://scim.example.test/scim/v2"
    ) -> None:
        if not bearer_token:
            raise ValueError("SCIM bearer token is required")
        self._expected = f"Bearer {bearer_token}".encode()
        self._base = base_url.rstrip("/")
        self._users: dict[str, dict] = {}
        self._groups: dict[str, dict] = {}
        self._lock = threading.Lock()

    def handle(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        if not _authorized(headers, self._expected):
            return _error(401, "Invalid authorization")
        parsed = urlsplit(path)
        route = parsed.path.rstrip("/") or "/"
        prefix = "/scim/v2"
        if route.startswith(prefix):
            route = route[len(prefix) :] or "/"
        query = parse_qs(parsed.query, keep_blank_values=False)
        try:
            payload = json.loads(body.decode("utf-8")) if body else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _error(400, "Request body is not JSON")
        with self._lock:
            return self._route(method, route, query, payload)

    def _route(self, method, route, query, payload):
        if route == "/ServiceProviderConfig" and method == "GET":
            return _json(200, _service_provider_config())
        if route == "/ResourceTypes" and method == "GET":
            return _json(200, _resource_types())
        if route == "/Schemas" and method == "GET":
            return _json(200, _schemas())
        if route == "/Users" and method == "GET":
            return self._list_users(query)
        if route == "/Users" and method == "POST":
            return self._create_user(payload)
        if route.startswith("/Users/") and method == "GET":
            return self._get_user(route.split("/", 2)[2])
        if route.startswith("/Users/") and method == "PUT":
            return self._replace_user(route.split("/", 2)[2], payload)
        if route.startswith("/Users/") and method == "PATCH":
            return self._patch_user(route.split("/", 2)[2], payload)
        if route.startswith("/Users/") and method == "DELETE":
            return self._delete_user(route.split("/", 2)[2])
        if route == "/Groups" and method == "GET":
            return self._list_groups(query)
        if route == "/Groups" and method == "POST":
            return self._create_group(payload)
        if route.startswith("/Groups/") and method == "PATCH":
            return self._patch_group(route.split("/", 2)[2], payload)
        return _error(404, "Endpoint not implemented in this demo stub")

    def _list_users(self, query):
        matched = list(self._users.values())
        if "filter" in query:
            expression = query["filter"][0]
            parsed = _FILTER.fullmatch(expression)
            if not parsed:
                return _error(400, "This demo supports only userName eq filters")
            wanted = parsed.group(1)
            matched = [user for user in matched if user["userName"] == wanted]
        return _page(matched, query, lambda user: self._user_document(user))

    def _create_user(self, payload):
        if not isinstance(payload, dict) or not payload.get("userName"):
            return _error(400, "userName is required")
        if any(user["userName"] == payload["userName"] for user in self._users.values()):
            return _error(409, "userName already exists")
        user = _new_user(payload)
        self._users[user["id"]] = user
        document = self._user_document(user)
        return _json(201, document, location=document["meta"]["location"])

    def _get_user(self, user_id):
        user = self._users.get(user_id)
        if user is None:
            return _error(404, "User not found")
        return _json(200, self._user_document(user))

    def _replace_user(self, user_id, payload):
        user = self._users.get(user_id)
        if user is None:
            return _error(404, "User not found")
        if not isinstance(payload, dict):
            return _error(400, "User document required")
        _apply_user_fields(user, payload)
        user["meta"]["lastModified"] = _now()
        return _json(200, self._user_document(user))

    def _patch_user(self, user_id, payload):
        user = self._users.get(user_id)
        if user is None:
            return _error(404, "User not found")
        operations = (payload or {}).get("Operations")
        if not isinstance(operations, list):
            return _error(400, "Operations are required")
        for operation in operations:
            if str(operation.get("op", "")).lower() != "replace":
                return _error(400, "This demo supports only replace patch operations on users")
            path = operation.get("path")
            value = operation.get("value")
            if not path and isinstance(value, dict):
                _apply_user_fields(user, value)
            elif path == "active":
                user["active"] = _as_bool(value)
            elif path == "userName" and isinstance(value, str):
                user["userName"] = value
            elif path == "name.givenName" and isinstance(value, str):
                user["name"]["givenName"] = value
            elif path == "name.familyName" and isinstance(value, str):
                user["name"]["familyName"] = value
            else:
                return _error(400, "Unsupported user patch")
        user["meta"]["lastModified"] = _now()
        return _json(200, self._user_document(user))

    def _delete_user(self, user_id):
        # Okta does not DELETE SCIM users. The method exists so the difference
        # from PATCH active=false is visible.
        if user_id not in self._users:
            return _error(404, "User not found")
        del self._users[user_id]
        return 204, [], b""

    def _list_groups(self, query):
        return _page(list(self._groups.values()), query, self._group_document)

    def _create_group(self, payload):
        if not isinstance(payload, dict) or not payload.get("displayName"):
            return _error(400, "displayName is required")
        group = {
            "id": str(uuid.uuid4()),
            "displayName": payload["displayName"],
            "members": [],
        }
        self._groups[group["id"]] = group
        document = self._group_document(group)
        return _json(201, document, location=f"{self._base}/Groups/{group['id']}")

    def _patch_group(self, group_id, payload):
        group = self._groups.get(group_id)
        if group is None:
            return _error(404, "Group not found")
        operations = (payload or {}).get("Operations")
        if not isinstance(operations, list):
            return _error(400, "Operations are required")
        for operation in operations:
            op = str(operation.get("op", "")).lower()
            path = operation.get("path") or ""
            if op == "add" and path == "members":
                for member in operation.get("value") or []:
                    member_id = member.get("value")
                    if member_id and member_id not in group["members"]:
                        group["members"].append(member_id)
            elif op == "remove":
                match = _MEMBER_REMOVE.fullmatch(path)
                if not match:
                    return _error(400, "Unsupported group member remove path")
                member_id = match.group(1)
                group["members"] = [item for item in group["members"] if item != member_id]
            else:
                return _error(400, "Unsupported group patch")
        return _json(200, self._group_document(group))

    def _user_document(self, user: dict) -> dict:
        schemas = [_USER_SCHEMA]
        document = {
            "schemas": schemas,
            "id": user["id"],
            "userName": user["userName"],
            "name": user["name"],
            "emails": [
                {
                    "value": user["userName"],
                    "type": "work",
                    "primary": True,
                }
            ],
            "active": user["active"],
            "externalId": user.get("externalId", ""),
            "groups": [],
            "meta": {
                "resourceType": "User",
                "created": user["meta"]["created"],
                "lastModified": user["meta"]["lastModified"],
                "location": f"{self._base}/Users/{user['id']}",
            },
        }
        if user.get("enterprise"):
            document["schemas"] = schemas + [_ENTERPRISE]
            document[_ENTERPRISE] = user["enterprise"]
        return document

    def _group_document(self, group: dict) -> dict:
        return {
            "schemas": [_GROUP_SCHEMA],
            "id": group["id"],
            "displayName": group["displayName"],
            "members": [{"value": member} for member in group["members"]],
            "meta": {"resourceType": "Group", "location": f"{self._base}/Groups/{group['id']}"},
        }


def _new_user(payload: dict) -> dict:
    now = _now()
    user = {
        "id": str(uuid.uuid4()),
        "userName": payload["userName"],
        "name": {"givenName": "", "familyName": ""},
        "active": True,
        "externalId": payload.get("externalId") or "",
        "enterprise": {},
        "meta": {"created": now, "lastModified": now},
    }
    _apply_user_fields(user, payload)
    return user


def _apply_user_fields(user: dict, payload: dict) -> None:
    if "userName" in payload and isinstance(payload["userName"], str):
        user["userName"] = payload["userName"]
    if "active" in payload:
        user["active"] = _as_bool(payload["active"])
    if "externalId" in payload and isinstance(payload["externalId"], str):
        user["externalId"] = payload["externalId"]
    name = payload.get("name")
    if isinstance(name, dict):
        if isinstance(name.get("givenName"), str):
            user["name"]["givenName"] = name["givenName"]
        if isinstance(name.get("familyName"), str):
            user["name"]["familyName"] = name["familyName"]
    enterprise = payload.get(_ENTERPRISE)
    if isinstance(enterprise, dict):
        user["enterprise"] = {
            key: value
            for key, value in enterprise.items()
            if key in {"employeeNumber", "department"} and isinstance(value, str)
        }


def _as_bool(value) -> bool:
    if isinstance(value, str):
        return value.lower() == "true"
    return bool(value)


def _page(items, query, render):
    start_index = _positive_int(query.get("startIndex", ["1"])[0], default=1)
    count = _positive_int(query.get("count", ["100"])[0], default=100)
    start_index = max(start_index, 1)
    begin = start_index - 1
    page = items[begin : begin + count]
    body = {
        "schemas": [_LIST_SCHEMA],
        "totalResults": len(items),
        "startIndex": start_index,
        "itemsPerPage": len(page),
        "Resources": [render(item) for item in page],
    }
    return _json(200, body)


def _positive_int(raw: str, *, default: int) -> int:
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _service_provider_config() -> dict:
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "documentationUri": "https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20",
        "patch": {"supported": True},
        "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": 200},
        "changePassword": {"supported": False},
        "sort": {"supported": False},
        "etag": {"supported": False},
        "authenticationSchemes": [
            {
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Bearer token in the Authorization header. Demo secret only.",
            }
        ],
    }


def _resource_types() -> dict:
    return {
        "schemas": [_LIST_SCHEMA],
        "totalResults": 2,
        "Resources": [
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "User",
                "name": "User",
                "endpoint": "/Users",
            },
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "Group",
                "name": "Group",
                "endpoint": "/Groups",
            },
        ],
    }


def _schemas() -> dict:
    return {
        "schemas": [_LIST_SCHEMA],
        "totalResults": 1,
        "Resources": [
            {
                "id": _USER_SCHEMA,
                "name": "User",
                "description": "Demo user schema. active is required for Okta deprovisioning.",
            }
        ],
    }


def _authorized(headers: Mapping[str, str], expected: bytes) -> bool:
    presented = ""
    for key, value in headers.items():
        if str(key).lower() == "authorization":
            presented = str(value)
            break
    return hmac.compare_digest(presented.encode("utf-8"), expected)


def _json(status: int, body: dict, *, location: str | None = None):
    headers = [("Content-Type", "application/scim+json")]
    if location:
        headers.append(("Location", location))
    return status, headers, json.dumps(body).encode("utf-8")


def _error(status: int, detail: str):
    return _json(
        status,
        {"schemas": [_ERROR_SCHEMA], "status": str(status), "detail": detail},
    )


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
