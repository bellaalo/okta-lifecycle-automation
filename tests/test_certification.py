from jml.certification import build_report, classify, has_blocking_finding
from jml.models import EmploymentStatus, HRRecord


def _record(**overrides) -> HRRecord:
    data = {
        "employee_number": "E10001",
        "first_name": "Ada",
        "last_name": "Okoro",
        "email": "ada.okoro@example.com",
        "login": "ada.okoro@example.com",
        "title": "Engineer",
        "department": "Engineering",
        "user_type": "Employee",
        "cost_center": "CC-4100",
        "manager_employee_number": "E10003",
        "employment_status": EmploymentStatus.ACTIVE,
        "record_version": "1",
    }
    data.update(overrides)
    return HRRecord(**data)


def test_report_after_the_feed_has_no_blocking_findings(okta, catalog, feed):
    import io
    import tempfile
    from pathlib import Path

    from jml.audit import AuditLog
    from jml.lifecycle import IdempotencyLedger, run_feed

    with tempfile.TemporaryDirectory() as directory:
        run_feed(
            feed,
            okta,
            catalog,
            IdempotencyLedger(Path(directory) / "ledger.json"),
            AuditLog(io.StringIO()),
        )
    rows = build_report(feed, okta, catalog)
    assert not has_blocking_finding(rows)
    by_employee = {row.employee_number: row for row in rows}
    assert by_employee["E10006"].okta_status == "SUSPENDED"
    assert by_employee["E10007"].okta_status == "DEPROVISIONED"
    assert "JML Expense Tool" in by_employee["E10001"].apps
    assert by_employee["E10007"].apps == ""
    assert "Everyone" not in by_employee["E10002"].groups


def test_certification_flags_the_dangerous_cases(catalog):
    hr = _record(employment_status=EmploymentStatus.TERMINATED)
    severity, findings = classify(
        hr=hr,
        okta_status="ACTIVE",
        group_names={"JML-Finance", "JML-Privileged-Access"},
        app_labels=["JML Expense Tool"],
        catalog=catalog,
    )
    assert severity == "critical"
    assert "terminated_but_active" in findings

    severity, findings = classify(
        hr=hr,
        okta_status="SUSPENDED",
        group_names=set(),
        app_labels=[],
        catalog=catalog,
    )
    assert severity == "high"
    assert "terminated_but_not_deprovisioned" in findings

    severity, findings = classify(
        hr=_record(),
        okta_status="ACTIVE",
        group_names={"JML-Engineering", "JML-Privileged-Access"},
        app_labels=[],
        catalog=catalog,
    )
    assert severity == "high"
    assert any(item.startswith("unexpected_privileged_group") for item in findings)

    severity, findings = classify(
        hr=_record(),
        okta_status=None,
        group_names=set(),
        app_labels=[],
        catalog=catalog,
    )
    assert severity == "high"
    assert findings == ["missing_in_okta"]

    severity, findings = classify(
        hr=None,
        okta_status="ACTIVE",
        group_names={"JML-Privileged-Access"},
        app_labels=[],
        catalog=catalog,
        employee_number=None,
    )
    assert severity == "high"
    assert "orphaned_privileged_access" in findings
    assert "missing_employee_number" in findings


def test_aligned_active_engineer_is_ok(catalog):
    severity, findings = classify(
        hr=_record(),
        okta_status="ACTIVE",
        group_names={"JML-Engineering", "JML-Engineering-App", "Everyone"},
        app_labels=["JML Expense Tool"],
        catalog=catalog,
    )
    assert (severity, findings) == ("ok", ["aligned"])
