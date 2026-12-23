"""Canonical Azure wire mapping and immutable local approval material."""

from __future__ import annotations

import gzip
import hashlib
import json
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from io import BytesIO

from sentinellite.reporting.telemetry import TelemetryExport

from sentinellite_azure.config import Destination
from sentinellite_azure.telemetry_input import ValidationError

MAX_REQUEST_BYTES = 256 * 1024
MAX_GROUPS_BYTES = 32 * 1024
MAX_WIRE_BYTES = 256 * 1024


@dataclass(frozen=True, slots=True)
class ApprovalSnapshot:
    destination: Destination
    canonical_body: bytes
    wire_body: bytes
    digest: str
    groups_bytes: int
    export_id: str
    exported_at: str
    alert_count: int

    def is_fresh(self, now: datetime) -> bool:
        age = now - datetime.fromisoformat(self.exported_at)
        return -timedelta(minutes=5) <= age <= timedelta(hours=24)

    def verify_payload(self) -> None:
        if (
            len(self.canonical_body) > MAX_REQUEST_BYTES
            or len(self.wire_body) > MAX_WIRE_BYTES
            or self.groups_bytes > MAX_GROUPS_BYTES
            or hashlib.sha256(self.canonical_body).hexdigest() != self.digest
            or not _gzip_matches(self.wire_body, self.canonical_body)
        ):
            raise ValidationError("Approval payload integrity check failed.")


def _encode(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _compress(payload: bytes) -> bytes:
    buffer = BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0, compresslevel=9) as stream:
        stream.write(payload)
    return buffer.getvalue()


def _gzip_matches(wire: bytes, payload: bytes) -> bool:
    decoder = zlib.decompressobj(wbits=31)
    try:
        expanded = decoder.decompress(wire, len(payload) + 1)
    except zlib.error:
        return False
    return (
        decoder.eof
        and not decoder.unused_data
        and not decoder.unconsumed_tail
        and expanded == payload
    )


def build_snapshot(telemetry: TelemetryExport, destination: Destination) -> ApprovalSnapshot:
    groups = [group.to_dict() for group in telemetry.groups]
    groups_size = len(_encode(groups))
    if groups_size > MAX_GROUPS_BYTES:
        raise ValidationError("Groups exceed the encoded size limit.")
    canonical = _encode(
        [
            {
                "SchemaVersion": telemetry.schema_version,
                "OutputType": telemetry.output_type,
                "ExportId": telemetry.export_id,
                "ExportedAt": telemetry.exported_at,
                "AlertCount": telemetry.alert_count,
                "Groups": groups,
            }
        ]
    )
    if len(canonical) > MAX_REQUEST_BYTES:
        raise ValidationError("Request exceeds the uncompressed size limit.")
    wire = _compress(canonical)
    if len(wire) > MAX_WIRE_BYTES:
        raise ValidationError("Gzip request exceeds the wire size limit.")
    snapshot = ApprovalSnapshot(
        destination,
        canonical,
        wire,
        hashlib.sha256(canonical).hexdigest(),
        groups_size,
        telemetry.export_id,
        telemetry.exported_at,
        telemetry.alert_count,
    )
    snapshot.verify_payload()
    return snapshot
