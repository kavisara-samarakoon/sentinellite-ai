"""Versioned destination configuration for an explicitly approved public origin."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from sentinellite.reporting.telemetry import check_json_nesting_depth

from sentinellite_azure.telemetry_input import ValidationError, read_private_input

MAX_CONFIG_BYTES = 16 * 1024
MAX_CONFIG_DEPTH = 8
STREAM = "Custom-SentinelLiteTelemetryV1"
TABLE = "SentinelLiteTelemetry_CL"
OUTPUT_STREAM = f"Custom-{TABLE}"
AUTH_MODE = "system_assigned_managed_identity"
API_VERSION = "2023-01-01"
AZURE_FIELDS = frozenset(
    {
        "ingestion_endpoint",
        "dcr_immutable_id",
        "dcr_resource_id",
        "workspace_resource_id",
        "stream_name",
        "output_stream",
        "managed_identity_principal_id",
        "auth_mode",
    }
)
_GUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_ORIGIN = re.compile(r"https://([a-z0-9.-]+)(?::443)?", re.ASCII)
_INGEST_SUFFIX = ".ingest.monitor.azure.com"
_RESOURCE_ROOT = (
    rf"/subscriptions/{_GUID}/resourceGroups/" r"(?![.])[-a-zA-Z0-9_.()]{1,90}(?<![.])/providers/"
)
_DCR_RESOURCE_ID = re.compile(
    _RESOURCE_ROOT + r"Microsoft\.Insights/dataCollectionRules/[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}"
)
_WORKSPACE_RESOURCE_ID = re.compile(
    _RESOURCE_ROOT
    + r"Microsoft\.OperationalInsights/workspaces/[a-zA-Z0-9][a-zA-Z0-9-]{2,61}[a-zA-Z0-9]"
)


@dataclass(frozen=True, slots=True)
class Destination:
    """Exact origin from trusted config and the expected Azure routing metadata."""

    origin: str
    dcr_immutable_id: str
    dcr_resource_id: str
    workspace_resource_id: str
    stream_name: str
    output_stream: str
    managed_identity_principal_id: str

    @property
    def upload_uri(self) -> str:
        return (
            f"{self.origin}/dataCollectionRules/{self.dcr_immutable_id}"
            f"/streams/{self.stream_name}?api-version={API_VERSION}"
        )


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _reject_noninteger(_value: str) -> None:
    raise ValueError


def _check_origin(endpoint: str) -> None:
    # Compare the exact trusted configuration string. Reject inputs that would
    # require a URL parser to normalize the hostname, port, or delimiters.
    origin = _ORIGIN.fullmatch(endpoint)
    if origin is None:
        raise ValidationError("Invalid Azure ingestion origin.")
    host = origin[1]
    if (
        len(host) > 253
        or not host.endswith(_INGEST_SUFFIX)
        or not all(_LABEL.fullmatch(part) for part in host.split("."))
    ):
        raise ValidationError("Invalid Azure ingestion origin.")


def parse_config(raw: bytes) -> Destination:
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValidationError("Configuration exceeds the 16 KiB limit.")
    try:
        text = raw.decode("utf-8", errors="strict")
        check_json_nesting_depth(text, max_depth=MAX_CONFIG_DEPTH)
        data = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_float=_reject_noninteger,
            parse_constant=_reject_noninteger,
        )
    except (ValueError, RecursionError):
        raise ValidationError("Configuration is not strict bounded UTF-8 JSON.") from None
    if type(data) is not dict or data.keys() != {"config_version", "azure"}:
        raise ValidationError("Configuration must use the exact versioned schema.")
    if type(data["config_version"]) is not int or data["config_version"] != 1:
        raise ValidationError("Unsupported configuration version.")
    azure = data["azure"]
    if type(azure) is not dict or azure.keys() != AZURE_FIELDS:
        raise ValidationError("Configuration must use the exact Azure fields.")
    if any(type(value) is not str for value in azure.values()):
        raise ValidationError("Azure configuration fields must be strings.")

    _check_origin(azure["ingestion_endpoint"])
    if not re.fullmatch(r"dcr-[a-f0-9]{32}", azure["dcr_immutable_id"]):
        raise ValidationError("Invalid DCR immutable ID.")
    if not _DCR_RESOURCE_ID.fullmatch(azure["dcr_resource_id"]):
        raise ValidationError("Invalid DCR resource ID.")
    if not _WORKSPACE_RESOURCE_ID.fullmatch(azure["workspace_resource_id"]):
        raise ValidationError("Invalid workspace resource ID.")
    if azure["stream_name"] != STREAM or azure["output_stream"] != OUTPUT_STREAM:
        raise ValidationError("Unexpected Azure stream or output table.")
    principal = azure["managed_identity_principal_id"]
    if not re.fullmatch(_GUID, principal) or principal == "00000000-0000-0000-0000-000000000000":
        raise ValidationError("Invalid Managed Identity principal ID.")
    if azure["auth_mode"] != AUTH_MODE:
        raise ValidationError("Unsupported Azure authentication mode.")

    return Destination(
        azure["ingestion_endpoint"],
        azure["dcr_immutable_id"],
        azure["dcr_resource_id"],
        azure["workspace_resource_id"],
        azure["stream_name"],
        azure["output_stream"],
        principal,
    )


def load_config(path: Path) -> Destination:
    return parse_config(read_private_input(path, limit=MAX_CONFIG_BYTES, role="configuration"))


def checked_route(destination: Destination) -> dict[str, object]:
    """Revalidate the immutable destination using the same config rules as input."""
    azure = asdict(destination)
    azure["ingestion_endpoint"] = azure.pop("origin")
    azure["auth_mode"] = AUTH_MODE
    route = {"config_version": 1, "azure": azure}
    if parse_config(json.dumps(route).encode("utf-8")) != destination:
        raise ValidationError("Approval destination verification failed.")
    return route
