"""Offline preview and explicitly approved submission entry point."""

from __future__ import annotations

import argparse
import sys
import time
from datetime import UTC, datetime
from pathlib import Path


class _Parser(argparse.ArgumentParser):
    def error(self, _message: str) -> None:
        # argparse's default error can echo untrusted positional arguments.
        self.exit(2, "validation-failed: invalid command arguments\n")


def _confirm_send() -> bool:
    try:
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            return False
        print("Type SEND to approve this exact snapshot: ", end="", flush=True)
        return sys.stdin.readline(6) == "SEND\n"
    except (EOFError, KeyboardInterrupt, OSError, UnicodeError):
        return False


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        prog="sentinellite-azure",
        description="Preview one local telemetry artifact.",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command", required=True)
    upload = commands.add_parser(
        "upload", help="validate and preview without network access", allow_abbrev=False
    )
    upload.add_argument("telemetry", type=Path)
    upload.add_argument("--config", type=Path, required=True)
    upload.add_argument(
        "--send", action="store_true", help="require interactive approval to submit"
    )
    args = parser.parse_args(argv)

    try:
        from sentinellite_azure.config import TABLE, load_config
        from sentinellite_azure.mapping import build_snapshot
        from sentinellite_azure.telemetry_input import ValidationError, load_telemetry
    except ImportError:
        print("validation-failed: install the verified development core wheel", file=sys.stderr)
        return 2

    try:
        snapshot = build_snapshot(load_telemetry(args.telemetry), load_config(args.config))
        fresh = snapshot.is_fresh(datetime.now(UTC))
        if args.send and not fresh:
            raise ValidationError("Telemetry is outside the live freshness window.")

        if args.send:
            from sentinellite_azure.approval import approval_bytes

            approved = approval_bytes(snapshot)

        destination = snapshot.destination
        print(
            f"URI: {destination.upload_uri}\n"
            f"DCR resource: {destination.dcr_resource_id}\n"
            f"Workspace: {destination.workspace_resource_id}\n"
            f"Table: {TABLE}\n"
            f"Expected Managed Identity principal: {destination.managed_identity_principal_id}\n"
            f"Export: {snapshot.export_id} at {snapshot.exported_at}\n"
            f"Alerts: {snapshot.alert_count}\n"
            f"Canonical SHA-256: {snapshot.digest}\n"
            f"Bytes (JSON / Groups / gzip): {len(snapshot.canonical_body)} / "
            f"{snapshot.groups_bytes} / {len(snapshot.wire_body)}\n"
            f"Live freshness: {'eligible' if fresh else 'ineligible'}"
        )

        if not args.send:
            print("dry-run-completed")
            return 0
        if not _confirm_send():
            print("operator-declined", file=sys.stderr)
            return 3
        started = time.monotonic()
        if approval_bytes(snapshot) != approved:
            raise ValidationError("Approval snapshot changed after confirmation.")
        if not snapshot.is_fresh(datetime.now(UTC)):
            raise ValidationError("Telemetry expired before execution.")
        from sentinellite_azure.worker import supervise

        result = supervise(approved, started)
        print(result.value, file=sys.stdout if result.exit_code == 0 else sys.stderr)
        return result.exit_code
    except ValidationError as error:
        print(f"validation-failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
