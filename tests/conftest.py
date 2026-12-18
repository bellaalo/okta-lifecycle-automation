from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from jml.auth import SswsAuth
from jml.catalog import load_catalog
from jml.hr_feed import load_feed
from jml.okta_client import OktaClient
from tests.fake_okta import FakeOkta

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "config" / "role_catalog.json"
FEED_PATH = ROOT / "samples" / "hr-feed" / "employees.json"

REFERENCE_OVERRIDES = {
    "E10002": {},
    "E10003": {"profile": {"title": "Engineer"}},
    "E10004": {
        "profile": {
            "title": "Engineer",
            "department": "Engineering",
            "costCenter": "CC-4100",
        }
    },
    "E10006": {},
    "E10007": {},
    "E10008": {
        "status": "DEPROVISIONED",
        "profile": {
            "title": "Analyst",
            "department": "Finance",
            "costCenter": "CC-2200",
        },
        "direct": ["JML-Finance-App"],
        "extra_groups": ["JML-Finance"],
    },
}


@pytest.fixture
def catalog():
    return load_catalog(CATALOG_PATH)


@pytest.fixture
def feed():
    return load_feed(FEED_PATH)


@pytest.fixture
def fake_okta(catalog, feed):
    fake = FakeOkta(catalog)
    fake.seed({record.employee_number: record for record in feed}, REFERENCE_OVERRIDES)
    return fake


@pytest.fixture
def okta(fake_okta):
    return _client(fake_okta, dry_run=False)


def _client(fake: FakeOkta, *, dry_run: bool) -> OktaClient:
    return OktaClient(
        "https://dev-123456.okta.com",
        SswsAuth("test-token-do-not-log"),
        transport=httpx.MockTransport(fake.handler),
        dry_run=dry_run,
    )
