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
from itertools import islice, product
from pathlib import Path

import pytest

from sentinellite.reporting.schema import RISK_LEVEL_VALUES, SEVERITY_VALUES
from sentinellite.reporting.telemetry import (
    MAX_GROUPS,
    MAX_INPUT_ALERTS,
    TELEMETRY_ALLOWED_RULE_IDS,
    TELEMETRY_GROUP_KEYS,
    TELEMETRY_OUTPUT_TYPE,
    TELEMETRY_SCHEMA_VERSION,
    parse_telemetry_json,
)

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
UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{6})?Z$"
)
FIXTURES = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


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


def _parse_utc(value: object) -> datetime | None:
    if not isinstance(value, str) or not UTC_RE.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _is_kql_structurally_valid(row: dict[str, object]) -> bool:
    schema = row.get("SchemaVersion")
    export_id = row.get("ExportId")
    groups = row.get("Groups")
    alert_count = row.get("AlertCount")
    if not (
        type(schema) is int
        and schema == TELEMETRY_SCHEMA_VERSION
        and row.get("OutputType") == TELEMETRY_OUTPUT_TYPE
        and isinstance(export_id, str)
        and UUID4_RE.fullmatch(export_id)
        and _parse_utc(row.get("ExportedAt")) is not None
        and type(alert_count) is int
        and 0 <= alert_count <= MAX_INPUT_ALERTS
        and isinstance(groups, list)
        and len(groups) <= MAX_GROUPS
    ):
        return False

    keys = set()
    total = 0
    for group in groups:
        if not isinstance(group, dict) or group.keys() != TELEMETRY_GROUP_KEYS:
            return False
        rule, severity, risk, count = (
            group["rule_id"],
            group["severity"],
            group["risk_level"],
            group["count"],
        )
        if not (
            isinstance(rule, str)
            and rule in TELEMETRY_ALLOWED_RULE_IDS
            and isinstance(severity, str)
            and severity in SEVERITY_VALUES
            and isinstance(risk, str)
            and risk in RISK_LEVEL_VALUES
            and type(count) is int
            and 1 <= count <= MAX_INPUT_ALERTS
        ):
            return False
        key = (rule, severity, risk)
        if key in keys:
            return False
        keys.add(key)
        total += count
    return total == alert_count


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


def _window_rows(rows, cutoff):
    for row in rows:
        time_generated = _parse_utc(row.get("TimeGenerated"))
        if time_generated is not None and time_generated >= cutoff:
            yield row


def _analyze_rows(window_rows):
    variants_by_id: dict[str, dict[str, bool]] = defaultdict(dict)
    rows_by_id: Counter[str] = Counter()
    variant_payloads: dict[str, dict[str, object]] = {}

    for row in window_rows:
        raw_id = row.get("ExportId")
        # KQL has a typed string identity column. Keep synthetic wrong types
        # outside the namespace of valid UUIDs when classifying this model.
        export_id = raw_id if isinstance(raw_id, str) else ""
        variant_key = json.dumps(
            {field: row.get(field) for field in WIRE_REQUEST_KEYS},
            sort_keys=True,
            separators=(",", ":"),
        )
        variants_by_id[export_id][variant_key] = _is_kql_structurally_valid(row)
        rows_by_id[export_id] += 1
        variant_payloads[export_id] = row

    integrity = {}
    for export_id, variants in sorted(variants_by_id.items()):
        row_count = rows_by_id[export_id]
        variant_count = len(variants)
        invalid_count = sum(not valid for valid in variants.values())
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

    conflict_free = [
        variant_payloads[eid]
        for eid, info in integrity.items()
        if info["distinct_variants"] == 1 and info["invalid_variants"] == 0
    ]
    return integrity, conflict_free


def test_original_13_row_kql_expectations() -> None:
    now = datetime.fromisoformat(FIXTURES["fixed_clock_utc"])
    cutoff = now - timedelta(days=FIXTURES["query_window_days"])
    all_rows = FIXTURES["kql_simulation_stored_rows"]
    window_rows = list(_window_rows(all_rows, cutoff))
    assert (len(all_rows), len(window_rows)) == (13, 12)
    expected = FIXTURES["expected_kql_outcomes_within_7d_window"]
    integrity, conflict_free = _analyze_rows(window_rows)
    assert integrity == expected["integrity_by_export_id"]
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


@pytest.mark.parametrize(
    "case", FIXTURES["kql_adversarial_structure_cases"], ids=lambda case: case["label"]
)
def test_adversarial_stored_structure(case: dict) -> None:
    row = dict(FIXTURES["transformed_storage_records"][case.get("base", "multi_group")])
    row.update(case.get("row_changes", {}))
    if "group_changes" in case or "remove_group_key" in case:
        first, *remaining = row["Groups"]
        group = {**first, **case.get("group_changes", {})}
        if "remove_group_key" in case:
            del group[case["remove_group_key"]]
        row["Groups"] = [group, *remaining]
    if "generated_group_count" in case:
        count = case["generated_group_count"]
        keys = product(
            sorted(TELEMETRY_ALLOWED_RULE_IDS), sorted(SEVERITY_VALUES), sorted(RISK_LEVEL_VALUES)
        )
        row["Groups"] = [
            {"rule_id": rule, "severity": severity, "risk_level": risk, "count": 1}
            for rule, severity, risk in islice(keys, count)
        ]
        row["AlertCount"] = count
    assert _is_kql_structurally_valid(row) is case["valid"]


@pytest.mark.parametrize(
    "case", FIXTURES["kql_adversarial_identity_cases"], ids=lambda case: case["label"]
)
def test_identity_quarantine_and_window(case: dict) -> None:
    base = FIXTURES["transformed_storage_records"]["multi_group"]
    rows = [{**base, **changes} for changes in case["variants"]]
    cutoff = datetime.fromisoformat(FIXTURES["fixed_clock_utc"]) - timedelta(days=7)
    integrity, conflict_free = _analyze_rows(_window_rows(rows, cutoff))
    assert integrity[base["ExportId"]] == case["integrity"]
    assert len(conflict_free) == case["conflict_free_exports"]


def test_standalone_query_sections_use_the_same_stored_validation_and_contract() -> None:
    query_path = FIXTURE_PATH.parents[3] / "docs/cloud/azure-ingestion-queries.kql"
    sections = re.split(
        r"^// [1-5]\. ", query_path.read_text(encoding="utf-8"), flags=re.MULTILINE
    )[1:]
    assert len(sections) == 5
    validations = [
        section.split("let QueryWindow", 1)[1].split("dynamic_to_json(Groups);", 1)[0]
        for section in sections[:4]
    ]
    assert len(set(validations)) == 1
    rules = re.search(r"let RuleIds = dynamic\((\[.*?\])\)", validations[0], re.DOTALL)
    levels = re.search(r"let Levels = dynamic\((\[.*?\])\)", validations[0], re.DOTALL)
    assert rules and set(json.loads(rules[1])) == TELEMETRY_ALLOWED_RULE_IDS
    assert levels and set(json.loads(levels[1])) == SEVERITY_VALUES == RISK_LEVEL_VALUES
    analytic_section = sections[2]
    deduplication = analytic_section.index("join kind=leftanti (ExcludedIds)")
    assert analytic_section.index("| mv-expand Group = Groups") > deduplication
