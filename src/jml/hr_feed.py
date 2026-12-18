"""Load the fictional HR feed from CSV or JSON."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from jml.models import HRRecord, parse_hr_record


def load_feed(path: str | Path, *, restrict_domains: bool = True) -> list[HRRecord]:
    source = Path(path)
    text = source.read_text(encoding="utf-8-sig")
    if source.suffix.lower() == ".json":
        records = _from_json(text, restrict_domains=restrict_domains)
    else:
        records = _from_csv(text, restrict_domains=restrict_domains)
    _reject_duplicates(records)
    return records


def sort_for_processing(records: list[HRRecord]) -> list[HRRecord]:
    """Managers before their reports, so ``managerId`` can be resolved."""

    by_employee = {record.employee_number: record for record in records}
    ordered: list[HRRecord] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(employee_number: str) -> None:
        if employee_number in visited or employee_number in visiting:
            return
        visiting.add(employee_number)
        manager = by_employee[employee_number].manager_employee_number
        if manager and manager in by_employee:
            visit(manager)
        visiting.remove(employee_number)
        visited.add(employee_number)
        ordered.append(by_employee[employee_number])

    for record in records:
        visit(record.employee_number)
    return ordered


def _from_json(text: str, *, restrict_domains: bool) -> list[HRRecord]:
    payload = json.loads(text)
    if isinstance(payload, dict):
        rows = payload.get("employees")
    else:
        rows = payload
    if not isinstance(rows, list):
        raise ValueError("JSON feed must be a list or an object with an employees list")
    return [parse_hr_record(row, restrict_domains=restrict_domains) for row in rows]


def _from_csv(text: str, *, restrict_domains: bool) -> list[HRRecord]:
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    reader = csv.DictReader(lines)
    if reader.fieldnames is None or "employeeNumber" not in reader.fieldnames:
        raise ValueError("CSV feed is missing the employeeNumber column")
    return [parse_hr_record(row, restrict_domains=restrict_domains) for row in reader]


def _reject_duplicates(records: list[HRRecord]) -> None:
    employees: set[str] = set()
    logins: set[str] = set()
    for record in records:
        if record.employee_number in employees:
            raise ValueError(f"duplicate employeeNumber {record.employee_number}")
        if record.login.lower() in logins:
            raise ValueError(f"duplicate login {record.login}")
        employees.add(record.employee_number)
        logins.add(record.login.lower())
