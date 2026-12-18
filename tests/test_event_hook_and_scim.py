import json
import threading

import httpx

from jml.audit import AuditLog
from jml.hooks.event_hook import EventHookApp
from jml.http_util import make_server
from jml.scim.server import ScimApp


def test_event_hook_verification_and_delivery():
    import io

    audit = AuditLog(io.StringIO())
    app = EventHookApp("secret-value", audit)
    status, _, body = app.handle(
        "GET",
        "/hooks/lifecycle",
        {"Authorization": "secret-value", "x-okta-verification-challenge": "abc123"},
        b"",
    )
    assert status == 200
    assert json.loads(body) == {"verification": "abc123"}

    denied, _, _ = app.handle(
        "GET",
        "/hooks/lifecycle",
        {"x-okta-verification-challenge": "abc123"},
        b"",
    )
    assert denied == 401

    payload = {
        "eventType": "com.okta.event_hook",
        "data": {
            "events": [
                {
                    "uuid": "evt-1",
                    "eventType": "user.lifecycle.deactivate",
                    "outcome": {"result": "SUCCESS"},
                    "target": [
                        {
                            "id": "00uE10007",
                            "type": "User",
                            "alternateId": "gio.rossi@example.com",
                            "displayName": "Gio Rossi",
                        }
                    ],
                }
            ]
        },
    }
    status, _, body = app.handle(
        "POST",
        "/hooks/lifecycle",
        {"Authorization": "secret-value"},
        json.dumps(payload).encode(),
    )
    assert status == 204
    assert body == b""
    text = audit._stream.getvalue()
    assert "user.lifecycle.deactivate" in text
    assert "gio.rossi@example.com" in text


def test_scim_filter_create_and_deactivate_patch():
    app = ScimApp("demo-token")
    headers = {"Authorization": "Bearer demo-token"}
    status, _, body = app.handle(
        "GET",
        "/scim/v2/Users?filter=userName%20eq%20%22ada.okoro%40example.com%22&startIndex=1&count=100",
        headers,
        b"",
    )
    listed = json.loads(body)
    assert status == 200
    assert listed["totalResults"] == 0
    assert listed["Resources"] == []
    assert isinstance(listed["totalResults"], int)
    assert isinstance(listed["startIndex"], int)

    created = {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "ada.okoro@example.com",
        "externalId": "E10001",
        "name": {"givenName": "Ada", "familyName": "Okoro"},
        "active": True,
    }
    status, response_headers, body = app.handle(
        "POST", "/scim/v2/Users", headers, json.dumps(created).encode()
    )
    assert status == 201
    user = json.loads(body)
    assert user["active"] is True
    assert any(name == "Location" for name, _ in response_headers)

    patch = {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{"op": "replace", "value": {"active": False}}],
    }
    status, _, body = app.handle(
        "PATCH",
        f"/scim/v2/Users/{user['id']}",
        headers,
        json.dumps(patch).encode(),
    )
    assert status == 200
    assert json.loads(body)["active"] is False

    denied, _, body = app.handle("GET", "/scim/v2/Users", {}, b"")
    assert denied == 401
    assert json.loads(body)["status"] == "401"


def test_scim_group_push_and_http_adapter():
    app = ScimApp("demo-token")
    headers = {"Authorization": "Bearer demo-token"}
    status, _, body = app.handle(
        "POST",
        "/scim/v2/Groups",
        headers,
        json.dumps({"displayName": "JML-Engineering-App"}).encode(),
    )
    group = json.loads(body)
    assert status == 201
    status, _, body = app.handle(
        "PATCH",
        f"/scim/v2/Groups/{group['id']}",
        headers,
        json.dumps(
            {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "add", "path": "members", "value": [{"value": "user-1"}]}],
            }
        ).encode(),
    )
    assert json.loads(body)["members"] == [{"value": "user-1"}]
    status, _, body = app.handle(
        "PATCH",
        f"/scim/v2/Groups/{group['id']}",
        headers,
        json.dumps(
            {"Operations": [{"op": "remove", "path": 'members[value eq "user-1"]'}]}
        ).encode(),
    )
    assert json.loads(body)["members"] == []

    server = make_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        response = httpx.get(
            f"http://127.0.0.1:{port}/scim/v2/ServiceProviderConfig",
            headers=headers,
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert response.status_code == 200
    assert response.json()["patch"]["supported"] is True
    assert response.headers["x-jml-reference"] == "developer-org-demo"
