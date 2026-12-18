"""Access certification evidence for a reviewer.

This is not Okta Identity Governance. It compares the HR feed with Okta user
status, the groups this project owns, and application links, and it writes a
report a reviewer can read. The certification service app is granted read
scopes only.
"""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from jml.catalog import RoleCatalog
from jml.models import HRRecord, OktaUser

_RANK = {"ok": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Directory(Protocol):
    def iter_users(self) -> Iterable[OktaUser]: ...

    def list_user_groups(self, user_id: str) -> list: ...

    def list_app_labels(self, user_id: str) -> list[str]: ...


@dataclass(frozen=True)
class CertificationRow:
    employee_number: str
    login: str
    display_name: str
    hr_status: str
    okta_status: str
    okta_user_id: str
    groups: str
    apps: str
    severity: str
    findings: str

    def as_dict(self) -> dict[str, str]:
        return {
            "employeeNumber": self.employee_number,
            "login": self.login,
            "displayName": self.display_name,
            "hrStatus": self.hr_status,
            "oktaStatus": self.okta_status,
            "oktaUserId": self.okta_user_id,
            "groups": self.groups,
            "apps": self.apps,
            "severity": self.severity,
            "findings": self.findings,
        }


def build_report(
    records: list[HRRecord],
    directory: Directory,
    catalog: RoleCatalog,
) -> list[CertificationRow]:
    by_employee = {record.employee_number: record for record in records}
    seen: set[str] = set()
    rows: list[CertificationRow] = []
    for user in directory.iter_users():
        groups = [
            group.name
            for group in directory.list_user_groups(user.id)
            if getattr(group, "name", None) and group.name != "Everyone"
        ]
        apps = directory.list_app_labels(user.id)
        hr = by_employee.get(user.employee_number or "")
        if hr is not None:
            seen.add(hr.employee_number)
        rows.append(_row(hr, user, groups, apps, catalog))
    for record in records:
        if record.employee_number in seen:
            continue
        rows.append(_row(record, None, [], [], catalog))
    return rows


def has_blocking_finding(rows: list[CertificationRow]) -> bool:
    return any(row.severity in {"critical", "high"} for row in rows)


def write_report(rows: list[CertificationRow], destination: str, report_format: str) -> None:
    payload = [row.as_dict() for row in rows]
    if destination == "-":
        _write_stream(payload, report_format, None)
        return
    from pathlib import Path

    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        _write_stream(payload, report_format, handle)


def classify(
    *,
    hr: HRRecord | None,
    okta_status: str | None,
    group_names: set[str],
    app_labels: list[str],
    catalog: RoleCatalog,
    employee_number: str | None = None,
) -> tuple[str, list[str]]:
    findings: list[tuple[str, str]] = []
    if hr is None:
        return _orphaned(okta_status, group_names, catalog, employee_number)
    if okta_status is None:
        return _missing(hr)
    if hr.employment_status.value == "TERMINATED":
        findings.extend(_terminated(okta_status, app_labels))
    elif hr.employment_status.value == "LEAVE":
        findings.extend(_leave(okta_status))
    else:
        findings.extend(_active(hr, okta_status, group_names, catalog))
    if not findings:
        return "ok", ["aligned"]
    severity = max(findings, key=lambda item: _RANK[item[0]])[0]
    return severity, [code for _, code in findings]


def _row(
    hr: HRRecord | None,
    user: OktaUser | None,
    groups: list[str],
    apps: list[str],
    catalog: RoleCatalog,
) -> CertificationRow:
    severity, findings = classify(
        hr=hr,
        okta_status=user.status if user else None,
        group_names=set(groups),
        app_labels=apps,
        catalog=catalog,
        employee_number=user.employee_number if user else None,
    )
    first = hr.first_name if hr else user.profile.get("firstName", "") if user else ""
    last = hr.last_name if hr else user.profile.get("lastName", "") if user else ""
    return CertificationRow(
        employee_number=(hr.employee_number if hr else (user.employee_number if user else ""))
        or "",
        login=(hr.login if hr else user.login if user else ""),
        display_name=f"{first} {last}".strip(),
        hr_status=hr.employment_status.value if hr else "",
        okta_status=user.status if user else "",
        okta_user_id=user.id if user else "",
        groups=";".join(sorted(groups)),
        apps=";".join(apps),
        severity=severity,
        findings=";".join(findings),
    )


def _missing(hr: HRRecord) -> tuple[str, list[str]]:
    if hr.employment_status.value == "TERMINATED":
        return "ok", ["terminated_no_account"]
    if hr.employment_status.value == "LEAVE":
        return "medium", ["leave_missing_in_okta"]
    return "high", ["missing_in_okta"]


def _orphaned(
    okta_status: str | None,
    group_names: set[str],
    catalog: RoleCatalog,
    employee_number: str | None,
) -> tuple[str, list[str]]:
    findings: list[tuple[str, str]] = []
    if not employee_number:
        findings.append(("medium", "missing_employee_number"))
    if okta_status == "DEPROVISIONED":
        findings.append(("low", "deprovisioned_not_in_hr_feed"))
    else:
        findings.append(("medium", "not_in_hr_feed"))
    if group_names & catalog.privileged_group_names:
        findings.append(("high", "orphaned_privileged_access"))
    severity = max(findings, key=lambda item: _RANK[item[0]])[0]
    return severity, [code for _, code in findings]


def _terminated(okta_status: str, app_labels: list[str]) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    if okta_status == "ACTIVE":
        findings.append(("critical", "terminated_but_active"))
    elif okta_status != "DEPROVISIONED":
        findings.append(("high", "terminated_but_not_deprovisioned"))
    if app_labels and okta_status != "ACTIVE":
        findings.append(("high", "app_assigned_after_termination"))
    return findings


def _leave(okta_status: str) -> list[tuple[str, str]]:
    if okta_status == "SUSPENDED":
        return []
    if okta_status == "ACTIVE":
        return [("high", "leave_but_active")]
    if okta_status == "DEPROVISIONED":
        return [("medium", "leave_but_deprovisioned")]
    return [("medium", f"leave_unexpected_status:{okta_status}")]


def _active(
    hr: HRRecord,
    okta_status: str,
    group_names: set[str],
    catalog: RoleCatalog,
) -> list[tuple[str, str]]:
    if okta_status != "ACTIVE":
        return [("high", f"hr_active_okta_{okta_status}")]
    findings: list[tuple[str, str]] = []
    desired = catalog.groups_for_title(hr.title)
    if desired is None:
        findings.append(("medium", "title_not_in_role_catalog"))
        allowed_privileged: set[str] = set()
    else:
        desired_set = set(desired)
        allowed_privileged = desired_set & catalog.privileged_group_names
        for name in sorted(desired_set - group_names):
            findings.append(("medium", f"missing_managed_group:{name}"))
        for name in sorted((group_names & catalog.managed_group_names) - desired_set):
            findings.append(("medium", f"unexpected_managed_group:{name}"))
    unexpected_privileged = (group_names & catalog.privileged_group_names) - allowed_privileged
    for name in sorted(unexpected_privileged):
        findings.append(("high", f"unexpected_privileged_group:{name}"))
    expected_rules = catalog.expected_rule_groups(hr.department, hr.user_type)
    rule_names = {rule.name for rule in catalog.rule_groups}
    for name in sorted(expected_rules - group_names):
        findings.append(("medium", f"missing_rule_group:{name}"))
    for name in sorted((group_names & rule_names) - expected_rules):
        findings.append(("medium", f"unexpected_rule_group:{name}"))
    return findings


def _write_stream(payload: list[dict[str, str]], report_format: str, handle) -> None:
    import sys

    stream = handle or sys.stdout
    if report_format == "json":
        stream.write(json.dumps(payload, indent=2))
        stream.write("\n")
        return
    if not payload:
        return
    writer = csv.DictWriter(stream, fieldnames=list(payload[0].keys()))
    writer.writeheader()
    writer.writerows(payload)
