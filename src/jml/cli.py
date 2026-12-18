"""Command line for the developer-org JML reference."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from jml.audit import AuditLog
from jml.auth import PrivateKeyJwtAuth, SswsAuth
from jml.catalog import load_catalog
from jml.certification import build_report, has_blocking_finding, write_report
from jml.hooks.event_hook import EventHookApp
from jml.hr_feed import load_feed
from jml.http_util import serve
from jml.lifecycle import IdempotencyLedger, run_feed
from jml.okta_client import OktaClient
from jml.scim.server import ScimApp

_LIFECYCLE_SCOPES = ["okta.users.manage", "okta.groups.manage"]
_CERTIFICATION_SCOPES = ["okta.users.read", "okta.groups.read", "okta.apps.read"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="jml",
        description="Reference joiner/mover/leaver automation for an Okta developer org.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Apply an HR feed to Okta")
    _add_feed_args(run)
    run.add_argument("--ledger", default=".audit/ledger.json")
    run.add_argument("--dry-run", action="store_true")
    run.add_argument("--ignore-ledger", action="store_true")
    run.set_defaults(handler=_cmd_run)

    certify = sub.add_parser("certify", help="Write an access certification report")
    _add_feed_args(certify)
    certify.add_argument("--output", default="-")
    certify.add_argument("--format", choices=("csv", "json"), default="csv")
    certify.add_argument(
        "--strict",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Exit 1 when a row is high or critical (default)",
    )
    certify.set_defaults(handler=_cmd_certify)

    hook = sub.add_parser("event-hook", help="Receive Okta event hooks")
    hook.add_argument("--host", default="127.0.0.1")
    hook.add_argument("--port", type=int, default=8080)
    hook.set_defaults(handler=_cmd_hook)

    scim = sub.add_parser("scim", help="Run the in-memory SCIM 2.0 stub")
    scim.add_argument("--host", default="127.0.0.1")
    scim.add_argument("--port", type=int, default=8081)
    scim.set_defaults(handler=_cmd_scim)

    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (OSError, ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


def _add_feed_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--feed", required=True)
    parser.add_argument("--catalog", default="config/role_catalog.json")
    parser.add_argument("--audit-log", default="-")
    parser.add_argument("--allow-external-domains", action="store_true")


def _cmd_run(args: argparse.Namespace) -> int:
    audit = AuditLog.open(args.audit_log)
    records = load_feed(args.feed, restrict_domains=not args.allow_external_domains)
    catalog = load_catalog(args.catalog)
    client = _client(_LIFECYCLE_SCOPES, audit, dry_run=args.dry_run)
    if client is None:
        return 2
    ledger = IdempotencyLedger(args.ledger)
    try:
        summary = run_feed(
            records,
            client,
            catalog,
            ledger,
            audit,
            ignore_ledger=args.ignore_ledger,
        )
    finally:
        client.close()
    print(
        f"applied={summary.applied} skipped={summary.skipped} failed={summary.failed}",
        file=sys.stderr,
    )
    return 1 if summary.failed else 0


def _cmd_certify(args: argparse.Namespace) -> int:
    audit = AuditLog.open(args.audit_log)
    records = load_feed(args.feed, restrict_domains=not args.allow_external_domains)
    catalog = load_catalog(args.catalog)
    scopes = _scopes_from_env(_CERTIFICATION_SCOPES)
    if any(scope.endswith(".manage") for scope in scopes):
        print(
            "warning: certification is a read. A manage scope is broader than this job needs.",
            file=sys.stderr,
        )
    client = _client(scopes, audit, dry_run=False)
    if client is None:
        return 2
    try:
        rows = build_report(records, client, catalog)
    finally:
        client.close()
    write_report(rows, args.output, args.format)
    audit.emit(
        "certification.report",
        "success",
        detail={"rows": len(rows), "blocking": has_blocking_finding(rows)},
    )
    if args.strict and has_blocking_finding(rows):
        return 1
    return 0


def _cmd_hook(args: argparse.Namespace) -> int:
    secret = os.environ.get("OKTA_EVENT_HOOK_AUTH", "")
    if not secret:
        print("Set OKTA_EVENT_HOOK_AUTH to the full Authorization header value.", file=sys.stderr)
        return 2
    app = EventHookApp(secret, AuditLog.open("-"))
    serve(app, args.host, args.port)
    return 0


def _cmd_scim(args: argparse.Namespace) -> int:
    token = os.environ.get("SCIM_BEARER_TOKEN", "")
    if not token:
        print("Set SCIM_BEARER_TOKEN. Do not use a production credential.", file=sys.stderr)
        return 2
    serve(ScimApp(token), args.host, args.port)
    return 0


def _client(default_scopes: list[str], audit: AuditLog, *, dry_run: bool) -> OktaClient | None:
    org_url = os.environ.get("OKTA_ORG_URL", "")
    if not org_url:
        print(
            "Set OKTA_ORG_URL to a developer org, for example https://dev-123456.okta.com",
            file=sys.stderr,
        )
        return None
    mode = os.environ.get("OKTA_AUTH_MODE", "oauth").lower()
    scopes = _scopes_from_env(default_scopes)
    if mode == "ssws":
        token = os.environ.get("OKTA_API_TOKEN", "")
        if not token:
            print("OKTA_AUTH_MODE=ssws requires OKTA_API_TOKEN.", file=sys.stderr)
            return None
        print(
            "warning: SSWS API tokens are unscoped and inherit the creator's admin role. "
            "Okta recommends an OAuth 2.0 service app with private_key_jwt.",
            file=sys.stderr,
        )
        auth = SswsAuth(token)
    elif mode == "oauth":
        client_id = os.environ.get("OKTA_CLIENT_ID", "")
        private_key = _private_key()
        if not client_id or not private_key:
            print(
                "OAuth mode requires OKTA_CLIENT_ID and OKTA_PRIVATE_KEY_FILE "
                "(or OKTA_PRIVATE_KEY_PEM for a local demo).",
                file=sys.stderr,
            )
            return None
        auth = PrivateKeyJwtAuth(
            client_id=client_id,
            private_key_pem=private_key,
            scopes=scopes,
            kid=os.environ.get("OKTA_PRIVATE_KEY_KID") or None,
        )
    else:
        print("OKTA_AUTH_MODE must be oauth or ssws.", file=sys.stderr)
        return None
    audit.emit(
        "service.start",
        "success",
        detail={"authMode": mode, "orgUrl": org_url, "scopes": scopes, "dryRun": dry_run},
    )
    return OktaClient(org_url, auth, dry_run=dry_run)


def _scopes_from_env(default: list[str]) -> list[str]:
    raw = os.environ.get("OKTA_SCOPES", "").strip()
    if not raw:
        return list(default)
    return raw.split()


def _private_key() -> str:
    file_name = os.environ.get("OKTA_PRIVATE_KEY_FILE")
    if file_name:
        return Path(file_name).read_text(encoding="utf-8")
    return os.environ.get("OKTA_PRIVATE_KEY_PEM", "")
