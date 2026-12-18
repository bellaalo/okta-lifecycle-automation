"""HR and Okta records used by the lifecycle service."""

from __future__ import annotations

import enum
import hashlib
import json
import re
from dataclasses import dataclass, field

# Kept narrow so a value cannot break out of an Okta search expression.
_EMPLOYEE_NUMBER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_COST_CENTER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_EXAMPLE_EMAIL = re.compile(r"^[^@\s/]+@example\.(com|org|net)$", re.IGNORECASE)
_USER_TYPE = re.compile(r"^[A-Za-z][A-Za-z ._-]{0,63}$")


class EmploymentStatus(enum.Enum):
    ACTIVE = "ACTIVE"
    LEAVE = "LEAVE"
    TERMINATED = "TERMINATED"


@dataclass(frozen=True)
class HRRecord:
    """One row from the HR system of record.

    ``record_version`` is the HR cursor and is written to the audit log.
    Idempotency uses :meth:`content_hash`, so a version bump with no attribute
    change does not call Okta again.
    """

    employee_number: str
    first_name: str
    last_name: str
    email: str
    login: str
    title: str
    department: str
    user_type: str
    cost_center: str
    manager_employee_number: str | None
    employment_status: EmploymentStatus
    record_version: str

    def content_hash(self) -> str:
        payload = {
            "costCenter": self.cost_center,
            "department": self.department,
            "email": self.email,
            "employeeNumber": self.employee_number,
            "employmentStatus": self.employment_status.value,
            "firstName": self.first_name,
            "lastName": self.last_name,
            "login": self.login,
            "managerEmployeeNumber": self.manager_employee_number or "",
            "title": self.title,
            "userType": self.user_type,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(raw).hexdigest()

    def okta_profile(self, manager_id: str | None) -> dict[str, str]:
        """Profile fragment for create and partial update.

        Only default Okta user schema attributes are sent. ``employeeNumber``
        is the correlation key. Credentials are never included.
        """

        profile = {
            "firstName": self.first_name,
            "lastName": self.last_name,
            "email": self.email,
            "login": self.login,
            "title": self.title,
            "department": self.department,
            "userType": self.user_type,
            "employeeNumber": self.employee_number,
            "costCenter": self.cost_center,
        }
        if manager_id:
            profile["managerId"] = manager_id
        return profile

    def target(self) -> dict[str, str]:
        return {
            "employeeNumber": self.employee_number,
            "login": self.login,
            "recordVersion": self.record_version,
        }


@dataclass
class OktaUser:
    id: str
    status: str
    profile: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_api(cls, data: dict) -> OktaUser:
        profile = data.get("profile") or {}
        cleaned = {key: value for key, value in profile.items() if isinstance(value, str)}
        return cls(id=str(data["id"]), status=str(data.get("status") or ""), profile=cleaned)

    @property
    def employee_number(self) -> str | None:
        value = self.profile.get("employeeNumber")
        return value or None

    @property
    def login(self) -> str:
        return self.profile.get("login", "")


@dataclass(frozen=True)
class OktaGroup:
    id: str
    name: str

    @classmethod
    def from_api(cls, data: dict) -> OktaGroup:
        profile = data.get("profile") or {}
        name = profile.get("name") or data.get("name") or ""
        return cls(id=str(data["id"]), name=str(name))


def profile_drift(current: dict[str, str], desired: dict[str, str]) -> dict[str, str]:
    """Keys whose desired value differs. Extra Okta attributes are left alone."""

    return {key: value for key, value in desired.items() if current.get(key) != value}


def parse_hr_record(raw: dict, *, restrict_domains: bool) -> HRRecord:
    employee_number = _required_token(raw, "employeeNumber", _EMPLOYEE_NUMBER)
    manager_raw = str(raw.get("managerEmployeeNumber") or "").strip()
    manager = manager_raw or None
    if manager is not None and not _EMPLOYEE_NUMBER.fullmatch(manager):
        raise ValueError(f"{employee_number}: managerEmployeeNumber is not a safe identifier")
    if manager == employee_number:
        raise ValueError(f"{employee_number}: a person cannot be their own manager")

    status_raw = str(raw.get("employmentStatus") or "").strip()
    try:
        status = EmploymentStatus(status_raw)
    except ValueError as exc:
        raise ValueError(
            f"{employee_number}: employmentStatus must be ACTIVE, LEAVE, or TERMINATED"
        ) from exc

    version = str(raw.get("recordVersion") or "").strip()
    if not version or len(version) > 64:
        raise ValueError(f"{employee_number}: recordVersion is required")

    return HRRecord(
        employee_number=employee_number,
        first_name=_person_name(raw, "firstName", employee_number),
        last_name=_person_name(raw, "lastName", employee_number),
        email=_email(raw, "email", employee_number, restrict_domains),
        login=_email(raw, "login", employee_number, restrict_domains),
        title=_bounded_text(raw, "title", employee_number, 128),
        department=_bounded_text(raw, "department", employee_number, 128),
        user_type=_required_pattern(raw, "userType", employee_number, _USER_TYPE),
        cost_center=_required_token(raw, "costCenter", _COST_CENTER),
        manager_employee_number=manager,
        employment_status=status,
        record_version=version,
    )


def _required_token(raw: dict, key: str, pattern: re.Pattern[str]) -> str:
    value = str(raw.get(key) or "").strip()
    if not pattern.fullmatch(value):
        raise ValueError(f"{key} must match {pattern.pattern}")
    return value


def _required_pattern(raw: dict, key: str, employee_number: str, pattern: re.Pattern[str]) -> str:
    value = str(raw.get(key) or "").strip()
    if not pattern.fullmatch(value):
        raise ValueError(f"{employee_number}: {key} has an unsupported value")
    return value


def _person_name(raw: dict, key: str, employee_number: str) -> str:
    return _bounded_text(raw, key, employee_number, 50)


def _bounded_text(raw: dict, key: str, employee_number: str, limit: int) -> str:
    value = str(raw.get(key) or "").strip()
    if not value or len(value) > limit:
        raise ValueError(f"{employee_number}: {key} must be 1..{limit} characters")
    if any(ord(character) < 32 for character in value):
        raise ValueError(f"{employee_number}: {key} contains a control character")
    if "/" in value or "\\" in value:
        raise ValueError(f"{employee_number}: {key} cannot contain a slash")
    return value


def _email(raw: dict, key: str, employee_number: str, restrict_domains: bool) -> str:
    value = str(raw.get(key) or "").strip()
    if not value or len(value) > 100 or any(character.isspace() for character in value):
        raise ValueError(f"{employee_number}: {key} is invalid")
    if "/" in value or "\\" in value or "%" in value:
        raise ValueError(f"{employee_number}: {key} cannot contain a path character")
    if restrict_domains and not _EXAMPLE_EMAIL.fullmatch(value):
        raise ValueError(
            f"{employee_number}: {key} must be an @example.com, @example.org, "
            "or @example.net address in this demo. Pass --allow-external-domains to override."
        )
    return value
