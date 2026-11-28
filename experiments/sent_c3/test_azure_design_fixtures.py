"""Offline pure-data validation for SENT-C3 synthetic fixtures and KQL semantics.

Design-only test outside ``src/`` and ``tests/``. Performs zero network,
credential, SDK, or Azure calls; validates fixture conformance with
``sentinellite.reporting.telemetry.parse_telemetry_json``, checks separated
6-field wire-request vs 7-field transformed-storage mappings, verifies
fixed-clock freshness boundaries, and exercises duplicate, conflict, invalid,
and query-window KQL expectations offline.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from sentinellite.reporting.telemetry import parse_telemetry_json

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures/synthetic_telemetry_and_mapping.json"
MAX_REQUEST_BODY_BYTES = 256 * 1024
MAX_GROUPS_FIELD_BYTES = 32 * 1024
WIRE_REQUEST_KEYS = {
    "SchemaVersion",
    "OutputType",
    "ExportId",
    "ExportedAt",
    "AlertCount",
    "Groups",
}
STORAGE_RECORD_KEYS = WIRE_REQUEST_KEYS | {"TimeGenerated"}
UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def _map_to_wire_request_record(envelope: dict[str, object]) -> dict[str, object]:
    return {
        "SchemaVersion": envelope["schema_version"],
        "OutputType": envelope["output_type"],
        "ExportId": envelope["export_id"],
        "ExportedAt": envelope["exported_at"],
        "AlertCount": envelope["alert_count"],
        "Groups": envelope["groups"],
    }


def _dcr_transform_record(wire_record: dict[str, object]) -> dict[str, object]:
    return {
        "TimeGenerated": wire_record["ExportedAt"],
        "SchemaVersion": wire_record["SchemaVersion"],
        "OutputType": wire_record["OutputType"],
        "ExportId": wire_record["ExportId"],
        "ExportedAt": wire_record["ExportedAt"],
        "AlertCount": wire_record["AlertCount"],
        "Groups": wire_record["Groups"],
    }


def _is_live_fresh(exported_at: str, *, now_utc: datetime) -> bool:
    ts = datetime.fromisoformat(exported_at)
    age = now_utc - ts
    return timedelta(minutes=-5) <= age <= timedelta(hours=24)


def _is_kql_structurally_valid(row: dict[str, object]) -> bool:
    groups = row["Groups"]
    group_len = len(groups) if isinstance(groups, list) else -1
    alert_count = int(row["AlertCount"])  # type: ignore[arg-type]
    return (
        row["SchemaVersion"] == 1
        and row["OutputType"] == "sentinellite_telemetry"
        and bool(UUID4_RE.fullmatch(str(row["ExportId"])))
        and 0 <= alert_count <= 1000
        and 0 <= group_len <= 128
        and ((alert_count == 0 and group_len == 0) or (alert_count > 0 and group_len > 0))
    )


def test_wire_request_and_transformed_storage_schemas_are_distinct() -> None:
    data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    for name, envelope in data["envelopes"].items():
        parsed = parse_telemetry_json(json.dumps(envelope))
        assert parsed.to_dict() == envelope, name
        wire = _map_to_wire_request_record(parsed.to_dict())
        stored = _dcr_transform_record(wire)
        assert set(wire) == WIRE_REQUEST_KEYS
        assert set(stored) == STORAGE_RECORD_KEYS
        assert len(json.dumps([wire]).encode("utf-8")) <= MAX_REQUEST_BODY_BYTES
        assert len(json.dumps(wire["Groups"]).encode("utf-8")) <= MAX_GROUPS_FIELD_BYTES

    for key, expected_wire in data["wire_request_records"].items():
        wire = _map_to_wire_request_record(data["envelopes"][key])
        assert wire == expected_wire
        assert _dcr_transform_record(wire) == data["transformed_storage_records"][key]


def test_fixed_clock_freshness_boundaries_and_local_validity_separation() -> None:
    data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    now = datetime.fromisoformat(data["fixed_clock_utc"])
    base_envelope = dict(data["envelopes"]["empty"])

    for case in data["freshness_boundary_cases"]:
        candidate = {**base_envelope, "exported_at": case["exported_at"]}
        assert parse_telemetry_json(json.dumps(candidate)).exported_at == case["exported_at"]
        assert _is_live_fresh(case["exported_at"], now_utc=now) is case["live_eligible"], case[
            "label"
        ]


def test_kql_exact_grouping_invalid_quarantine_and_window_boundary() -> None:
    data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    now = datetime.fromisoformat(data["fixed_clock_utc"])
    cutoff = now - timedelta(days=int(data["query_window_days"]))

    all_rows = data["kql_simulation_stored_rows"]
    window_rows = [
        row for row in all_rows if datetime.fromisoformat(row["TimeGenerated"]) >= cutoff
    ]
    assert len(all_rows) - len(window_rows) == 1  # out-of-window row excluded

    variants_by_id: dict[str, set[tuple[object, ...]]] = defaultdict(set)
    rows_by_id: Counter[str] = Counter()
    invalid_variants_by_id: Counter[str] = Counter()
    variant_payloads: dict[str, dict[str, object]] = {}

    for row in window_rows:
        export_id = str(row["ExportId"])
        valid = _is_kql_structurally_valid(row)
        canonical_groups = json.dumps(row["Groups"], sort_keys=True, separators=(",", ":"))
        variant_key = (
            valid,
            row["SchemaVersion"],
            row["OutputType"],
            row["ExportedAt"],
            row["AlertCount"],
            canonical_groups,
        )
        if variant_key not in variants_by_id[export_id] and not valid:
            invalid_variants_by_id[export_id] += 1
        variants_by_id[export_id].add(variant_key)
        rows_by_id[export_id] += 1
        variant_payloads[export_id] = row

    integrity = {}
    for export_id, variants in sorted(variants_by_id.items()):
        row_count = rows_by_id[export_id]
        variant_count = len(variants)
        invalid_count = invalid_variants_by_id[export_id]
        if variant_count > 1:
            status = "conflicting-export-id"
        elif invalid_count > 0:
            status = "invalid-stored-record"
        elif row_count == 1:
            status = "single"
        else:
            status = "identical-replay"
        integrity[export_id] = {
            "ingested_rows": row_count,
            "distinct_variants": variant_count,
            "invalid_variants": invalid_count,
            "status": status,
        }

    expected = data["expected_kql_outcomes_within_7d_window"]
    assert integrity == expected["integrity_by_export_id"]

    conflict_free = [
        variant_payloads[eid]
        for eid, info in integrity.items()
        if info["distinct_variants"] == 1 and info["invalid_variants"] == 0
    ]
    assert len(conflict_free) == expected["conflict_free_exports"]
    assert (
        sum(1 for row in conflict_free if row["AlertCount"] == 0)
        == expected["conflict_free_empty_exports"]
    )
    assert (
        sum(int(row["AlertCount"]) for row in conflict_free)
        == expected["total_conflict_free_alerts"]
    )

    group_totals: Counter[tuple[str, str, str]] = Counter()
    for row in conflict_free:
        for group in row["Groups"]:
            group_totals[(group["rule_id"], group["severity"], group["risk_level"])] += int(
                group["count"]
            )

    actual_totals = [
        {
            "rule_id": rule_id,
            "severity": severity,
            "risk_level": risk_level,
            "conflict_free_alerts": total,
        }
        for (rule_id, severity, risk_level), total in sorted(group_totals.items())
    ]
    assert actual_totals == expected["conflict_free_group_totals"]
