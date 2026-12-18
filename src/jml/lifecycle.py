"""Joiner, mover, and leaver orchestration.

The HR feed is the source of truth for employment. Okta group rules, declared
in Terraform, own department groups. This service owns a short list of direct
app-role groups and the user lifecycle.

Deactivation is destructive: Okta deprovisions application assignments, and
downstream apps may delete the person's data. Suspension is the reversible
step used for leave and as the immediate lock before a termination finishes.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from jml.audit import AuditLog
from jml.catalog import RoleCatalog
from jml.hr_feed import sort_for_processing
from jml.models import HRRecord, OktaUser, profile_drift
from jml.okta_client import OktaClient, OktaError


class LifecycleError(Exception):
    pass


@dataclass
class FeedSummary:
    applied: int = 0
    skipped: int = 0
    failed: int = 0
    failures: list[str] = field(default_factory=list)


class IdempotencyLedger:
    """Remembers the last content hash applied for each employee.

    The ledger is an optimization. ``--ignore-ledger`` re-reads Okta and
    converges again. A record is marked only after every call for that person
    succeeds, so a partial failure runs again.
    """

    def __init__(self, path) -> None:
        from pathlib import Path

        self.path = Path(path)
        self._records: dict[str, str] = {}
        if self.path.exists():
            import json

            payload = json.loads(self.path.read_text(encoding="utf-8"))
            self._records = {
                str(key): str(value) for key, value in payload.get("records", {}).items()
            }

    def seen(self, employee_number: str, content_hash: str) -> bool:
        return self._records.get(employee_number) == content_hash

    def mark(self, employee_number: str, content_hash: str) -> None:
        import json

        self._records[employee_number] = content_hash
        self.path.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps({"version": 1, "records": self._records}, indent=2, sort_keys=True)
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(body + "\n", encoding="utf-8")
        temporary.replace(self.path)


def run_feed(
    records: list[HRRecord],
    client: OktaClient,
    catalog: RoleCatalog,
    ledger: IdempotencyLedger,
    audit: AuditLog,
    *,
    ignore_ledger: bool = False,
) -> FeedSummary:
    summary = FeedSummary()
    by_employee = {record.employee_number: record for record in records}
    for record in sort_for_processing(records):
        content_hash = record.content_hash()
        if not ignore_ledger and ledger.seen(record.employee_number, content_hash):
            audit.emit(
                "record.skip",
                "skipped",
                target=record.target(),
                detail={"reason": "content_hash"},
            )
            summary.skipped += 1
            continue
        try:
            apply_record(record, client, catalog, audit, by_employee)
        except (OktaError, LifecycleError) as exc:
            summary.failed += 1
            summary.failures.append(record.employee_number)
            request_id = getattr(exc, "request_id", None) or client.last_request_id
            audit.emit(
                "record.failed",
                "error",
                target=record.target(),
                detail={"error": type(exc).__name__, "message": str(exc)},
                okta_request_id=request_id,
            )
            continue
        summary.applied += 1
        if not client.dry_run:
            ledger.mark(record.employee_number, content_hash)
    return summary


def apply_record(
    record: HRRecord,
    client: OktaClient,
    catalog: RoleCatalog,
    audit: AuditLog,
    by_employee: dict[str, HRRecord],
) -> None:
    user = _find_user(record, client)
    if record.employment_status.value == "TERMINATED":
        _terminate(record, user, client, audit)
        return
    if record.employment_status.value == "LEAVE":
        _leave(record, user, client, audit)
        return
    _ensure_active(record, user, client, catalog, audit, by_employee)


def _find_user(record: HRRecord, client: OktaClient) -> OktaUser | None:
    user = client.find_by_employee_number(record.employee_number)
    by_login = client.get_user(record.login)
    if user and by_login and user.id != by_login.id:
        raise LifecycleError(f"{record.login} belongs to Okta user {by_login.id}")
    if by_login and by_login.employee_number and by_login.employee_number != record.employee_number:
        raise LifecycleError(
            f"{record.login} already belongs to employeeNumber {by_login.employee_number}"
        )
    return user or by_login


def _ensure_active(
    record: HRRecord,
    user: OktaUser | None,
    client: OktaClient,
    catalog: RoleCatalog,
    audit: AuditLog,
    by_employee: dict[str, HRRecord],
) -> None:
    outcome = "dry_run" if client.dry_run else "success"
    manager_id = _manager_id(record, client, by_employee, audit)
    desired = record.okta_profile(manager_id)
    if user is None:
        if client.dry_run:
            audit.emit("user.create", outcome, target=record.target(), detail={"status": "STAGED"})
            _audit_planned_groups(record, catalog, audit, outcome)
            audit.emit(
                "user.activate", outcome, target=record.target(), detail={"sendEmail": False}
            )
            return
        try:
            user = client.create_user(desired, activate=False)
        except OktaError as exc:
            if not exc.already_exists:
                raise
            user = client.get_user(record.login)
            if user is None:
                raise
            audit.emit(
                "user.create",
                outcome,
                target=_target(record, user),
                detail={"reason": "login_already_exists"},
                okta_request_id=exc.request_id,
            )
        else:
            audit.emit(
                "user.create",
                outcome,
                target=_target(record, user),
                detail={"status": user.status},
                okta_request_id=client.last_request_id,
            )
    if user.status == "DEPROVISIONED":
        _rehire(record, user, desired, client, catalog, audit, outcome)
        return
    if user.status == "SUSPENDED":
        if not client.dry_run:
            client.unsuspend_user(user.id)
        audit.emit(
            "user.unsuspend",
            outcome,
            target=_target(record, user),
            okta_request_id=client.last_request_id,
        )
        user.status = "ACTIVE"
    if user.status == "STAGED":
        _sync_profile_and_groups(record, user, desired, client, catalog, audit, outcome)
        if not client.dry_run:
            client.activate_user(user.id, send_email=False)
        audit.emit(
            "user.activate",
            outcome,
            target=_target(record, user),
            detail={"sendEmail": False, "previousStatus": "STAGED"},
            okta_request_id=client.last_request_id,
        )
        return
    if user.status == "PROVISIONED":
        _sync_profile_and_groups(record, user, desired, client, catalog, audit, outcome)
        audit.emit(
            "user.confirm",
            outcome,
            target=_target(record, user),
            detail={"status": "PROVISIONED", "note": "waiting for the user to finish activation"},
        )
        return
    if user.status not in {"ACTIVE", "LOCKED_OUT", "RECOVERY", "PASSWORD_EXPIRED"}:
        raise LifecycleError(f"cannot converge status {user.status}")
    _sync_profile_and_groups(record, user, desired, client, catalog, audit, outcome)
    detail = {"status": user.status}
    if user.status == "LOCKED_OUT":
        detail["note"] = "profile and groups were updated; the account was not unlocked"
    audit.emit("user.sync", outcome, target=_target(record, user), detail=detail)


def _rehire(
    record: HRRecord,
    user: OktaUser,
    desired: dict[str, str],
    client: OktaClient,
    catalog: RoleCatalog,
    audit: AuditLog,
    outcome: str,
) -> None:
    """Activate, then write the profile again.

    Okta ignores profile updates on a DEPROVISIONED user unless the org has
    enabled edits of deactivated profiles. The pre-activate write is best
    effort so orgs with that setting reconcile group rules during activation.
    The post-activate write is required.
    """

    if client.dry_run:
        audit.emit("user.activate", outcome, target=_target(record, user), detail={"rehire": True})
        return
    try:
        client.update_user(user.id, desired)
    except OktaError as exc:
        audit.emit(
            "user.profile_update",
            "warning",
            target=_target(record, user),
            detail={"phase": "before_activate", "message": exc.summary},
            okta_request_id=exc.request_id,
        )
    client.activate_user(user.id, send_email=False)
    audit.emit(
        "user.activate",
        outcome,
        target=_target(record, user),
        detail={"rehire": True, "sendEmail": False},
        okta_request_id=client.last_request_id,
    )
    user.status = "ACTIVE"
    _sync_profile_and_groups(record, user, desired, client, catalog, audit, outcome)


def _leave(record: HRRecord, user: OktaUser | None, client: OktaClient, audit: AuditLog) -> None:
    outcome = "dry_run" if client.dry_run else "success"
    if user is None:
        # A person who has never joined should not be activated onto apps
        # just because the feed says they are on leave. Leave them uncreated
        # when there is no account, and say so.
        audit.emit(
            "user.leave",
            outcome,
            target=record.target(),
            detail={"reason": "no_okta_account"},
        )
        return
    if user.status == "DEPROVISIONED":
        audit.emit(
            "user.leave",
            "warning",
            target=_target(record, user),
            detail={"reason": "refusing_to_reactivate_deprovisioned_user"},
        )
        return
    if not client.dry_run:
        client.revoke_sessions(user.id, oauth_tokens=True, forget_devices=False)
    if user.status == "SUSPENDED":
        audit.emit(
            "user.leave",
            outcome,
            target=_target(record, user),
            detail={"status": "SUSPENDED"},
            okta_request_id=client.last_request_id,
        )
        return
    if user.status != "ACTIVE":
        audit.emit(
            "user.leave",
            "warning",
            target=_target(record, user),
            detail={
                "reason": "suspend_requires_ACTIVE",
                "status": user.status,
                "sessionsRevoked": True,
            },
            okta_request_id=client.last_request_id,
        )
        return
    if not client.dry_run:
        client.suspend_user(user.id)
    audit.emit(
        "user.suspend",
        outcome,
        target=_target(record, user),
        detail={"reason": "leave", "sessionsRevoked": True, "forgetDevices": False},
        okta_request_id=client.last_request_id,
    )


def _terminate(
    record: HRRecord,
    user: OktaUser | None,
    client: OktaClient,
    audit: AuditLog,
) -> None:
    """Revoke sessions, suspend when the user is ACTIVE, then deactivate.

    Suspend is synchronous and blocks sign-in while deactivation is still
    running. Deactivation is the destructive step and is skipped when the
    user is already DEPROVISIONED. Sessions are still revoked in that case.
    """

    outcome = "dry_run" if client.dry_run else "success"
    if user is None:
        audit.emit(
            "user.terminate", outcome, target=record.target(), detail={"reason": "no_okta_account"}
        )
        return
    if not client.dry_run:
        client.revoke_sessions(user.id, oauth_tokens=True, forget_devices=True)
    revoke_id = client.last_request_id
    if user.status == "DEPROVISIONED":
        audit.emit(
            "user.terminate",
            outcome,
            target=_target(record, user),
            detail={"reason": "already_deprovisioned", "sessionsRevoked": True},
            okta_request_id=revoke_id,
        )
        return
    if user.status == "ACTIVE":
        if not client.dry_run:
            client.suspend_user(user.id)
        audit.emit(
            "user.suspend",
            outcome,
            target=_target(record, user),
            detail={"reason": "terminate_lock"},
            okta_request_id=client.last_request_id,
        )
    if not client.dry_run:
        client.deactivate_user(user.id, send_email=False)
    audit.emit(
        "user.deactivate",
        outcome,
        target=_target(record, user),
        detail={
            "previousStatus": user.status,
            "sendEmail": False,
            "sessionsRevoked": True,
            "forgetDevices": True,
            "warning": "deactivation deprovisions application assignments",
        },
        okta_request_id=client.last_request_id,
    )


def _sync_profile_and_groups(
    record: HRRecord,
    user: OktaUser,
    desired: dict[str, str],
    client: OktaClient,
    catalog: RoleCatalog,
    audit: AuditLog,
    outcome: str,
) -> None:
    changed = profile_drift(user.profile, desired)
    if changed and not client.dry_run:
        client.update_user(user.id, changed)
        user.profile.update(changed)
    if changed:
        audit.emit(
            "user.profile_update",
            outcome,
            target=_target(record, user),
            detail={"changed": changed},
            okta_request_id=client.last_request_id,
        )
    _reconcile_groups(record, user, client, catalog, audit, outcome)


def _reconcile_groups(
    record: HRRecord,
    user: OktaUser,
    client: OktaClient,
    catalog: RoleCatalog,
    audit: AuditLog,
    outcome: str,
) -> None:
    desired = catalog.groups_for_title(record.title)
    if desired is None:
        raise LifecycleError(
            f"title {record.title!r} is not in the role catalog; direct groups were not changed"
        )
    if client.dry_run:
        _audit_planned_groups(record, catalog, audit, outcome)
        return
    current = {group.name: group.id for group in client.list_user_groups(user.id)}
    for name in desired:
        if name in current:
            continue
        group = client.get_group_by_name(name)
        if group is None:
            raise LifecycleError(
                f"Okta group {name} was not found. Apply the Terraform configuration first."
            )
        client.add_user_to_group(group.id, user.id)
        audit.emit(
            "group.add",
            outcome,
            target=_target(record, user),
            detail={"group": name},
            okta_request_id=client.last_request_id,
        )
    for name in catalog.managed_group_names:
        if name in desired or name not in current:
            continue
        client.remove_user_from_group(current[name], user.id)
        audit.emit(
            "group.remove",
            outcome,
            target=_target(record, user),
            detail={"group": name},
            okta_request_id=client.last_request_id,
        )


def _audit_planned_groups(
    record: HRRecord, catalog: RoleCatalog, audit: AuditLog, outcome: str
) -> None:
    desired = catalog.groups_for_title(record.title) or ()
    audit.emit(
        "group.reconcile",
        outcome,
        target=record.target(),
        detail={"desiredGroups": list(desired)},
    )


def _manager_id(
    record: HRRecord,
    client: OktaClient,
    by_employee: dict[str, HRRecord],
    audit: AuditLog,
) -> str | None:
    manager_number = record.manager_employee_number
    if not manager_number:
        return None
    manager_record = by_employee.get(manager_number)
    if manager_record and manager_record.employment_status.value == "TERMINATED":
        audit.emit(
            "user.manager",
            "warning",
            target=record.target(),
            detail={"reason": "manager_terminated", "managerEmployeeNumber": manager_number},
        )
        return None
    manager = client.find_by_employee_number(manager_number)
    if manager is None:
        if client.dry_run and manager_record is not None:
            return None
        audit.emit(
            "user.manager",
            "warning",
            target=record.target(),
            detail={"reason": "manager_not_in_okta", "managerEmployeeNumber": manager_number},
        )
        return None
    return manager.id


def _target(record: HRRecord, user: OktaUser) -> dict[str, str]:
    target = record.target()
    target["oktaUserId"] = user.id
    return target
