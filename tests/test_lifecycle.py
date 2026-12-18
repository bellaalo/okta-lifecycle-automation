import io

import httpx

from jml.audit import AuditLog
from jml.auth import SswsAuth
from jml.lifecycle import IdempotencyLedger, run_feed
from jml.okta_client import OktaClient
from tests.conftest import _client
from tests.fake_okta import FakeOkta, user_id


def _run(okta, fake_okta, catalog, feed, tmp_path, *, ignore_ledger=False, audit=None):
    ledger = IdempotencyLedger(tmp_path / "ledger.json")
    stream = audit or AuditLog(io.StringIO())
    summary = run_feed(
        feed,
        okta,
        catalog,
        ledger,
        stream,
        ignore_ledger=ignore_ledger,
    )
    return summary, ledger, stream


def test_sample_feed_converges_and_is_idempotent(okta, fake_okta, catalog, feed, tmp_path):
    stream = io.StringIO()
    audit = AuditLog(stream)
    summary, ledger, _ = _run(okta, fake_okta, catalog, feed, tmp_path, audit=audit)
    assert summary.failed == 0
    assert summary.applied == 8

    def names(employee_number):
        return fake_okta.names_for(user_id(employee_number))

    assert fake_okta.users[user_id("E10001")]["status"] == "ACTIVE"
    assert names("E10001") == {"JML-Engineering", "JML-Engineering-App"}
    assert names("E10002") == {"JML-Engineering", "JML-Engineering-App"}
    assert names("E10003") == {
        "JML-Engineering",
        "JML-Engineering-App",
        "JML-Engineering-Approvers",
        "JML-Privileged-Access",
    }
    assert names("E10004") == {"JML-Finance", "JML-Finance-App"}
    assert names("E10005") == {"JML-Contractors", "JML-Engineering-App"}
    assert fake_okta.users[user_id("E10006")]["status"] == "SUSPENDED"
    assert names("E10006") == {"JML-Engineering", "JML-Engineering-App"}
    assert fake_okta.users[user_id("E10007")]["status"] == "DEPROVISIONED"
    assert fake_okta.users[user_id("E10008")]["status"] == "ACTIVE"
    assert names("E10008") == {"JML-Engineering", "JML-Engineering-App"}

    benito = [
        call
        for call in fake_okta.calls
        if call["method"] != "GET" and user_id("E10002") in call["path"]
    ]
    assert benito == []
    gio = [
        (call["method"], call["path"].rsplit("/", 1)[-1])
        for call in fake_okta.calls
        if call["method"] != "GET" and user_id("E10007") in call["path"]
    ]
    assert gio == [("DELETE", "sessions"), ("POST", "suspend"), ("POST", "deactivate")]
    assert fake_okta.users[user_id("E10007")]["revocations"] == [
        {"oauthTokens": "true", "forgetDevices": "true"}
    ]
    assert fake_okta.users[user_id("E10006")]["revocations"] == [
        {"oauthTokens": "true", "forgetDevices": "false"}
    ]
    activates = [call for call in fake_okta.calls if call["path"].endswith("/lifecycle/activate")]
    assert activates
    assert all(call["params"].get("sendEmail") == "false" for call in activates)
    assert all("password" not in (call["json"] or {}) for call in fake_okta.calls)
    text = stream.getvalue()
    assert "ACTIVATION-TOKEN-SHOULD-NOT-LEAK" not in text
    assert "test-token-do-not-log" not in text

    before = len(fake_okta.calls)
    second, _, _ = _run(okta, fake_okta, catalog, feed, tmp_path, audit=AuditLog(io.StringIO()))
    assert second.skipped == 8
    assert second.applied == 0
    assert len(fake_okta.calls) == before
    assert ledger.seen("E10001", feed[0].content_hash())


def test_partial_failure_is_retried(okta, fake_okta, catalog, feed, tmp_path):
    fake_okta.fail_once = ("PUT", "/groups/")
    summary, ledger, _ = _run(okta, fake_okta, catalog, feed, tmp_path)
    assert summary.failed == 1
    assert "E10003" in summary.failures
    assert not ledger.seen(
        "E10003",
        next(record.content_hash() for record in feed if record.employee_number == "E10003"),
    )
    again, ledger, _ = _run(okta, fake_okta, catalog, feed, tmp_path)
    assert again.failed == 0
    assert ledger.seen(
        "E10003",
        next(record.content_hash() for record in feed if record.employee_number == "E10003"),
    )
    assert "JML-Privileged-Access" in fake_okta.names_for(user_id("E10003"))


def test_dry_run_does_not_change_okta_or_the_ledger(fake_okta, catalog, feed, tmp_path):
    client = _client(fake_okta, dry_run=True)
    summary, ledger, _ = _run(client, fake_okta, catalog, feed, tmp_path)
    assert summary.failed == 0
    assert summary.applied == 8
    assert fake_okta.users[user_id("E10006")]["status"] == "ACTIVE"
    assert user_id("E10001") not in fake_okta.users
    assert not ledger.path.exists()
    writes = [call for call in fake_okta.calls if call["method"] != "GET"]
    assert writes == []


def test_login_collision_with_another_employee_is_refused(fake_okta, catalog, feed, tmp_path):
    stolen = fake_okta.users[user_id("E10002")]
    stolen["profile"]["login"] = "ada.okoro@example.com"
    stolen["profile"]["email"] = "ada.okoro@example.com"
    client = _client(fake_okta, dry_run=False)
    summary, _, _audit = _run(client, fake_okta, catalog, feed, tmp_path)
    assert "E10001" in summary.failures
    assert user_id("E10001") not in fake_okta.users


def test_existing_login_without_an_employee_number_is_reused(catalog, feed, tmp_path):
    ada = next(record for record in feed if record.employee_number == "E10001")
    chia = next(record for record in feed if record.employee_number == "E10003")
    fake = FakeOkta(catalog)
    fake.seed({chia.employee_number: chia}, {"E10003": {}})
    uid = "00uada"
    fake.users[uid] = {
        "id": uid,
        "status": "ACTIVE",
        "profile": ada.okta_profile(user_id("E10003")),
        "revocations": [],
    }
    del fake.users[uid]["profile"]["employeeNumber"]
    fake.direct[uid] = set()
    fake.membership[uid] = set()
    fake.recompute(uid)
    client = OktaClient(
        "https://dev-123456.okta.com",
        SswsAuth("token"),
        transport=httpx.MockTransport(fake.handler),
    )
    summary, _, _ = _run(client, fake, catalog, [chia, ada], tmp_path)
    assert summary.failed == 0
    assert fake.users[uid]["profile"]["employeeNumber"] == "E10001"
    assert uid in fake.users
    assert user_id("E10001") not in fake.users
