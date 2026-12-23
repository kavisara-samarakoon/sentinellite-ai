"""Isolated validation of the companion with synthetic, private fixtures."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import socket
import sys
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import Mock

import pytest
from sentinellite.reporting.telemetry import MAX_SAVED_TELEMETRY_BYTES, parse_telemetry_json

from sentinellite_azure import cli, environment, mapping, worker
from sentinellite_azure.config import (
    AUTH_MODE,
    MAX_CONFIG_BYTES,
    OUTPUT_STREAM,
    STREAM,
    parse_config,
)
from sentinellite_azure.outcomes import Outcome
from sentinellite_azure.telemetry_input import ValidationError, load_telemetry

NOW = datetime(2026, 11, 28, tzinfo=UTC)
HOST = "dcr-example-0000.eastus-1.ingest.monitor.azure.com"
SUBSCRIPTION = "/subscriptions/00000000-0000-0000-0000-000000000000"
RESOURCE_ROOT = f"{SUBSCRIPTION}/resourceGroups/rg-armsecnet-lab/providers"
CONFIG = {
    "ingestion_endpoint": f"https://{HOST}",
    "dcr_immutable_id": "dcr-" + "0" * 32,
    "dcr_resource_id": f"{RESOURCE_ROOT}/Microsoft.Insights/dataCollectionRules/dcr-sentinellite",
    "workspace_resource_id": f"{RESOURCE_ROOT}/Microsoft.OperationalInsights/workspaces/law-lab",
    "stream_name": STREAM,
    "output_stream": OUTPUT_STREAM,
    "managed_identity_principal_id": "11111111-1111-1111-1111-111111111111",
    "auth_mode": AUTH_MODE,
}
TELEMETRY = {
    "schema_version": 1,
    "output_type": "sentinellite_telemetry",
    "export_id": "11111111-1111-4111-8111-111111111111",
    "exported_at": "2026-11-28T00:00:00Z",
    "alert_count": 1,
    "groups": [{"rule_id": "AUTH-001", "severity": "low", "risk_level": "low", "count": 1}],
}


def config_json(**overrides: object) -> bytes:
    return json.dumps({"config_version": 1, "azure": {**CONFIG, **overrides}}).encode()


def private_file(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    path.chmod(0o600)
    return path


@pytest.fixture
def inputs(tmp_path: Path) -> tuple[Path, Path]:
    tmp_path.chmod(0o700)
    return (
        private_file(tmp_path / "synthetic-artifact.json", json.dumps(TELEMETRY).encode()),
        private_file(tmp_path / "synthetic-config.json", config_json()),
    )


def upload_args(inputs: tuple[Path, Path], *extra: str) -> list[str]:
    return ["upload", str(inputs[0]), "--config", str(inputs[1]), *extra]


@pytest.fixture(autouse=True)
def forbid_network_and_azure_imports(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("Network and Azure SDK access are prohibited in this suite")

    class BlockAzureImports:
        def find_spec(self, fullname, *_args):
            if fullname == "azure" or fullname.startswith("azure."):
                forbidden()

    for name in ("getaddrinfo", "gethostbyname", "create_connection", "socket"):
        monkeypatch.setattr(socket, name, forbidden)
    monkeypatch.setattr(sys, "meta_path", [BlockAzureImports(), *sys.meta_path])


@pytest.fixture
def fixed_clock(monkeypatch):
    class Clock(datetime):
        current = NOW

        @classmethod
        def now(cls, tz=None):
            return cls.current.astimezone(tz)

    monkeypatch.setattr(cli, "datetime", Clock)
    return Clock


@pytest.mark.parametrize("port", ["", ":443"])
def test_destination_keeps_exact_approved_origin_and_builds_the_uri(port: str):
    origin = f"https://{HOST}{port}"
    destination = parse_config(config_json(ingestion_endpoint=origin))
    assert destination.origin == origin
    assert destination.upload_uri == (
        f"{origin}/dataCollectionRules/{CONFIG['dcr_immutable_id']}"
        "/streams/Custom-SentinelLiteTelemetryV1?api-version=2023-01-01"
    )


@pytest.mark.parametrize(
    "origin",
    [
        f"http://{HOST}",
        f"https://{HOST}:444",
        f"https://{HOST}:0443",
        f"https://{HOST}/",
        f"https://{HOST}/dataCollectionRules/custom",
        f"https://{HOST}?api-version=2023-01-01",
        f"https://{HOST}?",
        f"https://{HOST}#",
        f"https://user@{HOST}",
        f"https://{HOST}@unrelated.invalid",
        f"https://{HOST}.",
        f"https://{HOST}.unrelated.invalid",
        f"https://{HOST.upper()}",
        f"https://.{HOST}",
        f"https://-{HOST}",
        f"https://{'a' * 64}.{HOST}",
        f"https://ā.{HOST}",
        f"https://%64cr.{HOST}",
        f"https://{HOST}\n",
        "https://ingest.monitor.azure.com",
        "https://169.254.169.254",
    ],
)
def test_rejects_noncanonical_or_unapproved_origins(origin):
    with pytest.raises(ValidationError, match="Invalid Azure ingestion origin"):
        parse_config(config_json(ingestion_endpoint=origin))


@pytest.mark.parametrize(
    "changes",
    [
        {"output_stream": "Custom-Other_CL"},
        {"stream_name": "Custom-Wrong"},
        {"dcr_immutable_id": "dcr-" + "0" * 32 + "/extra"},
        {"workspace_resource_id": CONFIG["dcr_resource_id"]},
        {"dcr_resource_id": CONFIG["dcr_resource_id"] + "?extra=x"},
        {"dcr_resource_id": CONFIG["dcr_resource_id"].replace("rg-armsecnet-lab", "..")},
        {"managed_identity_principal_id": "0" * 32},
        {"managed_identity_principal_id": "00000000-0000-0000-0000-000000000000"},
        {"auth_mode": "user_assigned_managed_identity"},
        {"managed_identity_principal_id": 7},
        {"extra": "PRIVATE"},
    ],
)
def test_destination_metadata_is_strict(changes):
    with pytest.raises(ValidationError):
        parse_config(config_json(**changes))


@pytest.mark.parametrize(
    "raw",
    [
        b'{"config_version":1,"config_version":1,"azure":{}}',
        b'{"config_version":1,"azure":{"duplicate":1,"duplicate":2}}',
        b'{"config_version":true,"azure":{}}',
        b'{"config_version":1.0,"azure":{}}',
        b'{"config_version":null,"azure":{}}',
        b'{"config_version":NaN,"azure":{}}',
        b'{"config_version":1e9999,"azure":{}}',
        b'{"config_version":2,"azure":{}}',
        b'{"config_version":1,"azure":[]}',
        b'{"config_version":1,"azure":{"secret":"\xff"}}',
        b"[" * 9 + b"]" * 9,
        b" " * (MAX_CONFIG_BYTES + 1),
    ],
)
def test_config_rejects_invalid_json_and_limits(raw):
    with pytest.raises(ValidationError):
        parse_config(raw)


@pytest.mark.parametrize("role", [0, 1])
@pytest.mark.parametrize("failure", ["mode", "parent-mode", "symlink", "directory", "fifo", "size"])
def test_reads_only_one_private_regular_file_per_input(inputs, role, failure, capsys):
    target = inputs[role]
    if failure == "mode":
        target.chmod(0o644)
    elif failure == "parent-mode":
        target.parent.chmod(0o755)
    elif failure == "symlink":
        original = target.rename(target.with_name("target.json"))
        target.symlink_to(original)
    elif failure == "directory":
        target.unlink()
        target.mkdir(mode=0o700)
    elif failure == "fifo":
        target.unlink()
        os.mkfifo(target, mode=0o600)
    else:
        limit = (MAX_SAVED_TELEMETRY_BYTES, MAX_CONFIG_BYTES)[role]
        target.write_bytes(b" " * (limit + 1))
    assert cli.main(upload_args(inputs)) == 2
    output = capsys.readouterr()
    assert not output.out and output.err.startswith("validation-failed:")
    assert str(target) not in output.err


def test_rejects_symlinked_final_parent(inputs, tmp_path):
    owner = tmp_path / "owner"
    owner.mkdir(mode=0o700)
    target = inputs[0].rename(owner / "telemetry.json")
    link = tmp_path / "directory-link"
    link.symlink_to(owner, target_is_directory=True)
    with pytest.raises(ValidationError):
        load_telemetry(link / target.name)


def test_unsupported_safety_flags_and_ownership_fail_closed(inputs, monkeypatch):
    with monkeypatch.context() as scoped:
        scoped.delattr(os, "O_NOFOLLOW")
        with pytest.raises(ValidationError):
            load_telemetry(inputs[0])
    actual_owner = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: actual_owner + 1)
    with pytest.raises(ValidationError):
        load_telemetry(inputs[0])


def test_post_read_metadata_consistency_is_enforced(inputs, monkeypatch):
    original_read = os.read
    source = inputs[0]
    inode = source.stat().st_ino

    def read_and_update(fd, size):
        data = original_read(fd, size)
        if data and os.fstat(fd).st_ino == inode:
            os.chmod(source, 0o400)
        return data

    monkeypatch.setattr(os, "read", read_and_update)
    with pytest.raises(ValidationError):
        load_telemetry(source)


def test_wire_mapping_is_deterministic_bounded_and_has_only_six_fields():
    telemetry = parse_telemetry_json(json.dumps(TELEMETRY))
    destination = parse_config(config_json())
    snapshot = mapping.build_snapshot(telemetry, destination)
    assert snapshot == mapping.build_snapshot(telemetry, destination)
    assert gzip.decompress(snapshot.wire_body) == snapshot.canonical_body
    assert snapshot.wire_body[4:8] == bytes(4)
    assert snapshot.digest == hashlib.sha256(snapshot.canonical_body).hexdigest()
    assert json.loads(snapshot.canonical_body) == [
        {
            "SchemaVersion": 1,
            "OutputType": "sentinellite_telemetry",
            "ExportId": TELEMETRY["export_id"],
            "ExportedAt": TELEMETRY["exported_at"],
            "AlertCount": 1,
            "Groups": TELEMETRY["groups"],
        }
    ]
    assert snapshot.digest.encode() not in snapshot.canonical_body
    with pytest.raises(FrozenInstanceError):
        snapshot.digest = "changed"
    with pytest.raises(FrozenInstanceError):
        snapshot.destination.origin = "changed"


@pytest.mark.parametrize("limit", ["MAX_REQUEST_BYTES", "MAX_GROUPS_BYTES", "MAX_WIRE_BYTES"])
def test_mapping_limits_are_enforced_on_produced_bytes(limit, monkeypatch):
    telemetry = parse_telemetry_json(json.dumps(TELEMETRY))
    destination = parse_config(config_json())
    snapshot = mapping.build_snapshot(telemetry, destination)
    limits = {
        "MAX_REQUEST_BYTES": len(snapshot.canonical_body),
        "MAX_GROUPS_BYTES": snapshot.groups_bytes,
        "MAX_WIRE_BYTES": len(snapshot.wire_body),
    }
    monkeypatch.setattr(mapping, limit, limits[limit])
    assert mapping.build_snapshot(telemetry, destination) == snapshot
    monkeypatch.setattr(mapping, limit, limits[limit] - 1)
    with pytest.raises(ValidationError, match="limit"):
        mapping.build_snapshot(telemetry, destination)


def test_changed_and_concatenated_gzip_or_changed_digest_is_rejected():
    snapshot = mapping.build_snapshot(
        parse_telemetry_json(json.dumps(TELEMETRY)), parse_config(config_json())
    )
    for changed in (
        replace(snapshot, wire_body=snapshot.wire_body + gzip.compress(b"")),
        replace(snapshot, wire_body=snapshot.wire_body[:-1]),
        replace(snapshot, wire_body=gzip.compress(b"x" * 100_000)),
        replace(snapshot, digest="0" * 64),
    ):
        with pytest.raises(ValidationError, match="integrity"):
            changed.verify_payload()


@pytest.mark.parametrize(
    ("offset", "eligible"),
    [
        (timedelta(hours=24), True),
        (timedelta(hours=24, microseconds=1), False),
        (-timedelta(minutes=5), True),
        (-timedelta(minutes=5, microseconds=1), False),
    ],
)
def test_freshness_has_inclusive_boundaries(offset, eligible):
    snapshot = mapping.build_snapshot(
        parse_telemetry_json(json.dumps(TELEMETRY)), parse_config(config_json())
    )
    assert snapshot.is_fresh(NOW + offset) is eligible


def test_dry_run_displays_safe_metadata_even_for_stale_input(inputs, fixed_clock, capsys):
    fixed_clock.current += timedelta(days=2)
    before = [path.read_bytes() for path in inputs]
    assert cli.main(upload_args(inputs)) == 0
    output = capsys.readouterr()
    assert "dry-run-completed" in output.out
    assert "Live freshness: ineligible" in output.out
    assert f"https://{HOST}/dataCollectionRules/" in output.out
    assert "Canonical SHA-256:" in output.out
    assert '{"' not in output.out
    assert all(str(path) not in output.out for path in inputs)
    assert [path.read_bytes() for path in inputs] == before


def test_confidential_failures_omit_paths_values_and_exception_chains(inputs, capsys):
    inputs[0].write_bytes(b'{"PRIVATE-TELEMETRY":NaN}')
    assert cli.main(upload_args(inputs)) == 2
    telemetry_error = capsys.readouterr().err
    inputs[0].write_bytes(json.dumps(TELEMETRY).encode())
    inputs[1].write_bytes(b'{"PRIVATE-CONFIG":"\xff"}')
    assert cli.main(upload_args(inputs)) == 2
    config_error = capsys.readouterr().err
    for output in (telemetry_error, config_error):
        assert (
            "validation-failed" in output and "PRIVATE" not in output and "Traceback" not in output
        )
        assert all(str(path) not in output for path in inputs)
    with pytest.raises(SystemExit, match="2"):
        cli.main(upload_args(inputs, "PRIVATE-ARGUMENT"))
    assert "PRIVATE-ARGUMENT" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "raw",
    [b"[" * 65 + b"]" * 65, b'{"schema_version":1,"schema_version":1}', b'"\\ud800"'],
)
def test_telemetry_boundary_rejects_malformed_or_deep_input(inputs, raw):
    inputs[0].write_bytes(raw)
    with pytest.raises(ValidationError, match="saved schema-v1 contract"):
        load_telemetry(inputs[0])


def test_send_flag_must_be_spelled_out(inputs, capsys):
    with pytest.raises(SystemExit, match="2"):
        cli.main(upload_args(inputs, "--sen"))
    assert "validation-failed" in capsys.readouterr().err


def test_noninteractive_refusal_does_not_read_confirmation(
    inputs, fixed_clock, monkeypatch, capsys
):
    class PipedInput(StringIO):
        def readline(self, *args):
            pytest.fail("Do not read a noninteractive confirmation")

    monkeypatch.setattr(sys, "stdin", PipedInput("SEND\n"))
    assert cli.main(upload_args(inputs, "--send")) == 3
    assert "operator-declined" in capsys.readouterr().err


@pytest.mark.parametrize(("answer", "exit_code"), [("no\n", 3), ("SEND\n", 4)])
def test_interactive_approval_requires_exact_confirmation(
    inputs, fixed_clock, monkeypatch, capsys, answer, exit_code
):
    class TtyInput(StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr(sys, "stdin", TtyInput(answer))
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    calls = []

    def supervise(data, started):
        calls.append((data, started))
        return Outcome.NOT_ATTEMPTED

    monkeypatch.setattr("sentinellite_azure.worker.supervise", supervise)
    assert cli.main(upload_args(inputs, "--send")) == exit_code
    output = capsys.readouterr()
    assert "Type SEND" in output.out
    expected = "operator-declined" if exit_code == 3 else "transmission-not-attempted"
    assert expected in output.err
    assert bool(calls) is (exit_code == 4)


@pytest.mark.parametrize(
    ("may_send", "result"),
    [(False, Outcome.NOT_ATTEMPTED), (True, Outcome.UNKNOWN), (True, Outcome.ACCEPTED)],
)
def test_cli_reports_outcome_after_interrupted_cleanup(
    inputs, fixed_clock, monkeypatch, capsys, may_send, result
):
    process = Mock()
    process.poll.return_value = None
    process.wait.side_effect = [KeyboardInterrupt("private cleanup detail"), 0]

    def exchange(_process, _approved, _deadline, state):
        state[0] = may_send
        if result is Outcome.ACCEPTED:
            return result
        raise TimeoutError("private exchange detail")

    monkeypatch.setattr(cli, "_confirm_send", lambda: True)
    monkeypatch.setattr(environment, "unsafe_environment", lambda: False)
    monkeypatch.setattr(worker, "datetime", fixed_clock)
    monkeypatch.setattr(worker.subprocess, "Popen", Mock(return_value=process))
    monkeypatch.setattr(worker, "_exchange", exchange)

    assert cli.main(upload_args(inputs, "--send")) == result.exit_code
    output = capsys.readouterr()
    if result is Outcome.ACCEPTED:
        assert output.out.splitlines()[-1] == result.value and not output.err
    else:
        assert output.err == f"{result.value}\n"
    assert "private" not in output.out + output.err


def test_paths_are_not_reread_after_confirmation(inputs, fixed_clock, monkeypatch, capsys):
    def confirm():
        for path in inputs:
            path.unlink()
        return True

    monkeypatch.setattr(cli, "_confirm_send", confirm)
    monkeypatch.setattr("sentinellite_azure.worker.supervise", lambda *_args: Outcome.NOT_ATTEMPTED)
    assert cli.main(upload_args(inputs, "--send")) == 4
    assert "transmission-not-attempted" in capsys.readouterr().err


def test_expiry_is_rechecked_after_confirmation(inputs, fixed_clock, monkeypatch, capsys):
    def confirm():
        fixed_clock.current += timedelta(hours=24, microseconds=1)
        return True

    monkeypatch.setattr(cli, "_confirm_send", confirm)
    assert cli.main(upload_args(inputs, "--send")) == 2
    assert "expired before execution" in capsys.readouterr().err


def test_confirmation_cannot_change_even_valid_destination_metadata(
    inputs, fixed_clock, monkeypatch, capsys
):
    snapshot = mapping.build_snapshot(
        load_telemetry(inputs[0]), parse_config(inputs[1].read_bytes())
    )
    monkeypatch.setattr(mapping, "build_snapshot", lambda *_: snapshot)

    def confirm():
        object.__setattr__(
            snapshot.destination,
            "managed_identity_principal_id",
            "22222222-2222-2222-2222-222222222222",
        )
        return True

    monkeypatch.setattr(cli, "_confirm_send", confirm)
    monkeypatch.setattr(
        "sentinellite_azure.worker.supervise", lambda *_: pytest.fail("Supervisor started")
    )
    assert cli.main(upload_args(inputs, "--send")) == 2
    assert "snapshot changed" in capsys.readouterr().err
