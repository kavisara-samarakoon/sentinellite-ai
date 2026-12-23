"""Constrained input acquisition through the exact-development core wheel."""

from pathlib import Path

from sentinellite.reporting.telemetry import (
    MAX_SAVED_TELEMETRY_BYTES,
    TelemetryExport,
    parse_telemetry_json,
)
from sentinellite.reporting.telemetry_io import read_bounded_report_bytes


class ValidationError(ValueError):
    """A validation failure with a fixed message suitable for the CLI."""


def read_private_input(path: Path, *, limit: int, role: str) -> bytes:
    try:
        return read_bounded_report_bytes(path, _max_bytes=limit)
    except (ValueError, OSError, NotImplementedError):
        raise ValidationError(f"Could not read private {role} input safely.") from None


def load_telemetry(path: Path) -> TelemetryExport:
    raw = read_private_input(path, limit=MAX_SAVED_TELEMETRY_BYTES, role="telemetry")
    try:
        return parse_telemetry_json(raw)
    except ValueError:
        raise ValidationError(
            "Telemetry input does not satisfy the saved schema-v1 contract."
        ) from None
