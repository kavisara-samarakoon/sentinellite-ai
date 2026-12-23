"""Fixed HTTPS upload using verified TLS and a single HTTP exchange."""

from __future__ import annotations

import errno
import http.client
import re
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

from sentinellite_azure.config import checked_route
from sentinellite_azure.mapping import ApprovalSnapshot
from sentinellite_azure.telemetry_input import ValidationError


class PreSendFailure(Exception):
    def __init__(self, transient: bool = False):
        self.transient = transient


class UncertainTransmission(Exception):
    """An exchange could have transmitted request bytes."""


@dataclass(frozen=True, slots=True)
class UploadResponse:
    status: int
    retry_after: str | None = None


def acceptable_token(token: str) -> bool:
    return (
        isinstance(token, str)
        and 0 < len(token) <= 16384
        and bool(re.fullmatch(r"[A-Za-z0-9._~+/=-]+", token))
    )


def _transient(error: OSError) -> bool:
    return (
        isinstance(error, (TimeoutError, ConnectionError))
        or (isinstance(error, socket.gaierror) and error.errno == socket.EAI_AGAIN)
        or error.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH}
    )


def upload_once(
    delivery: ApprovalSnapshot, token: str, deadline: float, *, monotonic, now
) -> UploadResponse:
    """Open a verified connection, then enforce eligibility at the POST boundary."""
    if not acceptable_token(token) or monotonic() >= deadline:
        raise PreSendFailure()
    try:
        checked_route(delivery.destination)
    except ValidationError:
        raise PreSendFailure() from None
    uri = urlsplit(delivery.destination.upload_uri)
    context = ssl.create_default_context()
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise PreSendFailure()
    connection = http.client.HTTPSConnection(
        uri.hostname,
        uri.port or 443,
        context=context,
        timeout=min(remaining, 5.0),
    )
    try:
        try:
            connection.connect()
            connection.auto_open = False
            if not delivery.is_fresh(now()):
                raise PreSendFailure()
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise PreSendFailure()
            connection.sock.settimeout(min(remaining, 15.0))
        except OSError as error:
            raise PreSendFailure(
                not isinstance(error, ssl.SSLError) and _transient(error)
            ) from None
        try:
            connection.request(
                "POST",
                f"{uri.path}?{uri.query}",
                body=delivery.wire_body,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Content-Encoding": "gzip",
                    "Accept": "application/json",
                },
            )
            with connection.getresponse() as response:
                retry_values = response.headers.get_all("Retry-After", [])
                retry_after = retry_values[0] if len(retry_values) == 1 else None
                if len(retry_values) > 1:
                    retry_after = ""
                return UploadResponse(response.status, retry_after)
        except (OSError, http.client.HTTPException):
            raise UncertainTransmission from None
    finally:
        try:
            connection.close()
        except OSError:
            pass  # Preserve the exchange result or failure classification.
