"""Thin Okta Management API client.

Redirects are not followed. An Okta error response is raised as
:class:`OktaError` and the activation response body is never returned to
callers, because ``sendEmail=false`` can include an activation token.

The client is single-threaded. ``last_request_id`` is the id of the latest
HTTP call.
"""

from __future__ import annotations

from collections.abc import Iterator
from urllib.parse import quote

import httpx

from jml.auth import Authenticator, validate_org_url
from jml.models import OktaGroup, OktaUser
from jml.rate_limit import RateLimiter

USER_AGENT = "okta-jml-reference/0.1 (developer-org-demo)"


class OktaError(Exception):
    def __init__(
        self,
        status_code: int,
        error_code: str,
        summary: str,
        *,
        request_id: str | None = None,
        causes: list[str] | None = None,
    ) -> None:
        self.status_code = status_code
        self.error_code = error_code
        self.summary = summary
        self.request_id = request_id
        self.causes = causes or []
        super().__init__(f"{status_code} {error_code}: {summary}")

    @classmethod
    def from_response(cls, response: httpx.Response) -> OktaError:
        request_id = response.headers.get("x-okta-request-id")
        code = ""
        summary = response.reason_phrase or "Okta request failed"
        causes: list[str] = []
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            code = str(body.get("errorCode") or "")
            summary = str(body.get("errorSummary") or summary)
            for cause in body.get("errorCauses") or []:
                if isinstance(cause, dict) and cause.get("errorSummary"):
                    causes.append(str(cause["errorSummary"]))
        return cls(
            response.status_code,
            code,
            summary,
            request_id=request_id,
            causes=causes,
        )

    @property
    def already_exists(self) -> bool:
        if self.error_code != "E0000001":
            return False
        text = " ".join(self.causes).lower()
        return "already exists" in text


class AmbiguousUserError(OktaError):
    pass


class OktaClient:
    def __init__(
        self,
        org_url: str,
        auth: Authenticator,
        *,
        transport: httpx.BaseTransport | None = None,
        limiter: RateLimiter | None = None,
        dry_run: bool = False,
    ) -> None:
        self.org_url = validate_org_url(org_url)
        self.dry_run = dry_run
        self._auth = auth
        self._limiter = limiter or RateLimiter()
        self._http = httpx.Client(
            base_url=self.org_url,
            transport=transport,
            follow_redirects=False,
            timeout=httpx.Timeout(30.0),
        )
        self._groups_by_name: dict[str, OktaGroup] = {}
        self.last_request_id: str | None = None
        auth.bind(self)

    def close(self) -> None:
        self._http.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict | None = None,
        json_body: dict | None = None,
        form: dict | None = None,
        authenticated: bool = True,
        expected: tuple[int, ...] = (200,),
    ) -> httpx.Response:
        self._limiter.before_request()
        refreshed = False
        for attempt in range(self._limiter.max_retries + 1):
            headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
            if json_body is not None:
                headers["Content-Type"] = "application/json"
            if authenticated:
                headers["Authorization"] = self._auth.authorization_header()
            response = self._http.request(
                method,
                path,
                params=params,
                json=json_body,
                data=form,
                headers=headers,
            )
            self.last_request_id = response.headers.get("x-okta-request-id")
            self._limiter.observe(response)
            if response.status_code == 429 and attempt < self._limiter.max_retries:
                self._limiter.sleep_for_retry(response, attempt)
                continue
            if (
                response.status_code == 401
                and authenticated
                and not refreshed
                and self._auth.invalidate()
            ):
                refreshed = True
                continue
            if response.status_code in expected:
                return response
            raise OktaError.from_response(response)
        raise OktaError(429, "E0000047", "rate limit retries exhausted")

    def get_user(self, id_or_login: str) -> OktaUser | None:
        path = "/api/v1/users/" + quote(id_or_login, safe="")
        try:
            response = self.request("GET", path, expected=(200,))
        except OktaError as exc:
            if exc.status_code == 404:
                return None
            raise
        return OktaUser.from_api(response.json())

    def find_by_employee_number(self, employee_number: str) -> OktaUser | None:
        # The value is validated before it is interpolated into the search.
        response = self.request(
            "GET",
            "/api/v1/users",
            params={
                "search": f'profile.employeeNumber eq "{employee_number}"',
                "limit": "2",
            },
        )
        rows = response.json()
        if not isinstance(rows, list):
            raise OktaError(200, "invalid_body", "user search did not return a list")
        if not rows:
            return None
        if len(rows) > 1:
            raise AmbiguousUserError(
                409,
                "ambiguous_employee_number",
                f"more than one user has employeeNumber {employee_number}",
            )
        return OktaUser.from_api(rows[0])

    def create_user(self, profile: dict[str, str], *, activate: bool) -> OktaUser:
        """POST /api/v1/users. ``activate`` is sent explicitly.

        Okta's default is ``activate=true``. This demo passes false so group
        membership can be written before activation.
        """

        if self.dry_run:
            return OktaUser(
                id=f"dryrun-{profile.get('employeeNumber', 'user')}",
                status="STAGED",
                profile=dict(profile),
            )
        response = self.request(
            "POST",
            "/api/v1/users",
            params={"activate": "true" if activate else "false"},
            json_body={"profile": profile},
            expected=(200,),
        )
        return OktaUser.from_api(response.json())

    def update_user(self, user_id: str, profile: dict[str, str]) -> OktaUser:
        """Partial update. POST is used so omitted attributes are kept.

        PUT replaces the profile and can clear attributes that were not sent.
        """

        if self.dry_run:
            return OktaUser(id=user_id, status="", profile=dict(profile))
        response = self.request(
            "POST",
            _user_path(user_id),
            json_body={"profile": profile},
            expected=(200,),
        )
        return OktaUser.from_api(response.json())

    def activate_user(self, user_id: str, *, send_email: bool) -> None:
        """Activate a STAGED or DEPROVISIONED user.

        The response can contain ``activationToken`` when ``sendEmail`` is
        false. The body is discarded so the token cannot reach the audit log.
        """

        if self.dry_run:
            return
        self.request(
            "POST",
            _user_path(user_id) + "/lifecycle/activate",
            params={"sendEmail": "true" if send_email else "false"},
            expected=(200,),
        )

    def suspend_user(self, user_id: str) -> None:
        if self.dry_run:
            return
        self.request("POST", _user_path(user_id) + "/lifecycle/suspend", expected=(200,))

    def unsuspend_user(self, user_id: str) -> None:
        if self.dry_run:
            return
        self.request("POST", _user_path(user_id) + "/lifecycle/unsuspend", expected=(200,))

    def deactivate_user(self, user_id: str, *, send_email: bool) -> None:
        if self.dry_run:
            return
        self.request(
            "POST",
            _user_path(user_id) + "/lifecycle/deactivate",
            params={"sendEmail": "true" if send_email else "false"},
            expected=(200,),
        )

    def revoke_sessions(self, user_id: str, *, oauth_tokens: bool, forget_devices: bool) -> None:
        """DELETE /api/v1/users/{id}/sessions.

        Okta documents that this clears identity-provider sessions and, when
        ``oauthTokens`` is true, OAuth refresh and access tokens. It does not
        clear sessions that web or native apps created for themselves.
        """

        if self.dry_run:
            return
        self.request(
            "DELETE",
            _user_path(user_id) + "/sessions",
            params={
                "oauthTokens": "true" if oauth_tokens else "false",
                "forgetDevices": "true" if forget_devices else "false",
            },
            expected=(204,),
        )

    def get_group_by_name(self, name: str) -> OktaGroup | None:
        cached = self._groups_by_name.get(name)
        if cached is not None:
            return cached
        # ``q`` is a prefix match, so every returned group is cached and the
        # caller still requires an exact name.
        for row in self._iter_collection("/api/v1/groups", {"q": name, "limit": "200"}):
            group = OktaGroup.from_api(row)
            if group.name:
                self._groups_by_name[group.name] = group
        return self._groups_by_name.get(name)

    def list_user_groups(self, user_id: str) -> list[OktaGroup]:
        groups = []
        path = _user_path(user_id) + "/groups"
        for row in self._iter_collection(path, {"limit": "200"}):
            group = OktaGroup.from_api(row)
            if group.name and group.name != "Everyone":
                groups.append(group)
        return groups

    def add_user_to_group(self, group_id: str, user_id: str) -> None:
        """PUT membership. Okta treats this as idempotent."""

        if self.dry_run:
            return
        self.request(
            "PUT",
            _membership_path(group_id, user_id),
            expected=(204,),
        )

    def remove_user_from_group(self, group_id: str, user_id: str) -> None:
        """DELETE membership. A 404 means the user is already absent."""

        if self.dry_run:
            return
        self.request(
            "DELETE",
            _membership_path(group_id, user_id),
            expected=(204, 404),
        )

    def iter_users(self) -> Iterator[OktaUser]:
        for row in self._iter_collection("/api/v1/users", {"limit": "200"}):
            yield OktaUser.from_api(row)

    def list_app_labels(self, user_id: str) -> list[str]:
        labels = []
        for row in self._iter_collection(_user_path(user_id) + "/appLinks", None):
            label = row.get("label") or row.get("appName") or ""
            if label:
                labels.append(str(label))
        return labels

    def _iter_collection(self, path: str, params: dict | None) -> Iterator[dict]:
        next_url: str | None = None
        first = True
        while first or next_url:
            first = False
            if next_url:
                response = self.request("GET", next_url)
            else:
                response = self.request("GET", path, params=params)
            body = response.json()
            if not isinstance(body, list):
                raise OktaError(response.status_code, "invalid_body", "expected a JSON list")
            yield from body
            next_url = _next_link(response.headers.get("link"))


def _user_path(user_id: str) -> str:
    return "/api/v1/users/" + quote(user_id, safe="")


def _membership_path(group_id: str, user_id: str) -> str:
    return f"/api/v1/groups/{quote(group_id, safe='')}/users/{quote(user_id, safe='')}"


def _next_link(header: str | None) -> str | None:
    if not header:
        return None
    for part in header.split(","):
        if 'rel="next"' not in part.replace(" ", ""):
            continue
        url = part.split(";", 1)[0].strip()
        if url.startswith("<") and url.endswith(">"):
            url = url[1:-1]
        return url or None
    return None
