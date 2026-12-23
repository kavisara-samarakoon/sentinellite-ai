"""Strict, bounded worker encoding for the exact locally approved snapshot."""

from __future__ import annotations

import base64
import hashlib
import json

from sentinellite.reporting.telemetry import validate_telemetry_data

from sentinellite_azure.config import checked_route, parse_config
from sentinellite_azure.mapping import MAX_WIRE_BYTES, ApprovalSnapshot, _encode
from sentinellite_azure.telemetry_input import ValidationError

# Two bounded base64 bodies, plus the allowlisted route metadata and envelope.
MAX_APPROVAL_BYTES = 704 * 1024
WIRE_FIELDS = {
    "SchemaVersion": "schema_version",
    "OutputType": "output_type",
    "ExportId": "export_id",
    "ExportedAt": "exported_at",
    "AlertCount": "alert_count",
    "Groups": "groups",
}


def approval_bytes(snapshot: ApprovalSnapshot) -> bytes:
    snapshot.verify_payload()
    route = checked_route(snapshot.destination)
    try:
        envelope = json.loads(snapshot.canonical_body)
        if (
            type(envelope) is not list
            or len(envelope) != 1
            or type(envelope[0]) is not dict
            or envelope[0].keys() != WIRE_FIELDS.keys()
            or _encode(envelope) != snapshot.canonical_body
        ):
            raise ValueError
        record = envelope[0]
        telemetry = validate_telemetry_data(
            {field: record[key] for key, field in WIRE_FIELDS.items()}
        )
        if (
            telemetry.export_id != snapshot.export_id
            or telemetry.exported_at != snapshot.exported_at
            or telemetry.alert_count != snapshot.alert_count
            or len(_encode(record["Groups"])) != snapshot.groups_bytes
        ):
            raise ValueError
    except (ValueError, TypeError, RecursionError):
        raise ValidationError("Approval metadata verification failed.") from None
    return _encode(
        {
            "route": route,
            "uri": snapshot.destination.upload_uri,
            "canonical": base64.b64encode(snapshot.canonical_body).decode("ascii"),
            "wire": base64.b64encode(snapshot.wire_body).decode("ascii"),
            "digest": snapshot.digest,
            "groups_bytes": snapshot.groups_bytes,
            "export_id": snapshot.export_id,
            "exported_at": snapshot.exported_at,
            "alert_count": snapshot.alert_count,
        }
    )


def read_approval(data: bytes, expected_hash: str) -> ApprovalSnapshot:
    if len(data) > MAX_APPROVAL_BYTES or hashlib.sha256(data).hexdigest() != expected_hash:
        raise ValidationError("Approval envelope verification failed.")
    try:
        document = json.loads(data)
        destination = parse_config(_encode(document["route"]))
        canonical = base64.b64decode(document["canonical"], validate=True)
        wire = base64.b64decode(document["wire"], validate=True)
        if (
            len(wire) > MAX_WIRE_BYTES
            or any(
                type(document[key]) is not str
                for key in ("digest", "export_id", "exported_at", "uri")
            )
            or any(type(document[key]) is not int for key in ("groups_bytes", "alert_count"))
        ):
            raise ValueError
        snapshot = ApprovalSnapshot(
            destination,
            canonical,
            wire,
            document["digest"],
            document["groups_bytes"],
            document["export_id"],
            document["exported_at"],
            document["alert_count"],
        )
        if approval_bytes(snapshot) != data:
            raise ValueError
        return snapshot
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ValidationError("Approval envelope verification failed.") from None
