from pathlib import Path

import pytest

from jml.hr_feed import load_feed, sort_for_processing
from jml.models import parse_hr_record

ROOT = Path(__file__).resolve().parents[1]


def test_csv_and_json_describe_the_same_people():
    json_feed = load_feed(ROOT / "samples" / "hr-feed" / "employees.json")
    csv_feed = load_feed(ROOT / "samples" / "hr-feed" / "employees.csv")
    assert [record.content_hash() for record in json_feed] == [
        record.content_hash() for record in csv_feed
    ]
    assert {record.employee_number for record in json_feed} == {
        "E10001",
        "E10002",
        "E10003",
        "E10004",
        "E10005",
        "E10006",
        "E10007",
        "E10008",
    }


def test_managers_are_processed_before_their_reports(feed):
    ordered = [record.employee_number for record in sort_for_processing(feed)]
    assert ordered.index("E10003") < ordered.index("E10001")
    assert ordered.index("E10003") < ordered.index("E10005")


def test_example_domain_guard_rejects_a_real_looking_address():
    row = {
        "employeeNumber": "E20001",
        "firstName": "Pat",
        "lastName": "Example",
        "email": "pat@company.test",
        "login": "pat@company.test",
        "title": "Engineer",
        "department": "Engineering",
        "userType": "Employee",
        "costCenter": "CC-4100",
        "managerEmployeeNumber": "",
        "employmentStatus": "ACTIVE",
        "recordVersion": "1",
    }
    with pytest.raises(ValueError, match="example.com"):
        parse_hr_record(row, restrict_domains=True)
    parse_hr_record(row, restrict_domains=False)


def test_employee_number_cannot_break_a_search_expression():
    row = {
        "employeeNumber": 'E1" or user.status eq "ACTIVE',
        "firstName": "Pat",
        "lastName": "Example",
        "email": "pat@example.com",
        "login": "pat@example.com",
        "title": "Engineer",
        "department": "Engineering",
        "userType": "Employee",
        "costCenter": "CC-4100",
        "employmentStatus": "ACTIVE",
        "recordVersion": "1",
    }
    with pytest.raises(ValueError):
        parse_hr_record(row, restrict_domains=True)
