"""Constrain the reviewed Azure Identity transport to Azure VM system-assigned IMDS."""

from __future__ import annotations

import http.client
import time
from importlib.metadata import version
from urllib.parse import parse_qsl, urlencode, urlsplit

from azure.core.pipeline.transport import HttpResponse, HttpTransport
from azure.identity import ManagedIdentityCredential

from sentinellite_azure.environment import unsafe_environment
from sentinellite_azure.transport import acceptable_token

SDK_VERSIONS = {"azure-identity": "1.27.0", "azure-core": "1.41.0", "msal": "1.39.0"}
SCOPE = "https://monitor.azure.com/.default"
IMDS = "169.254.169.254"
TOKEN_PATH = "/metadata/identity/oauth2/token"
PARAMS = {"api-version": "2018-02-01", "resource": "https://monitor.azure.com"}
MAX_IMDS_BODY = 64 * 1024


class IdentityError(Exception):
    """Fixed, sanitized boundary failure."""


def _read_response(connection, request):
    # The SDK supplies the reviewed request, but the actual socket destination and
    # bytes are pinned here. Standard library HTTPConnection has no proxy policy.
    connection.request(
        "GET",
        TOKEN_PATH + "?" + urlencode(PARAMS),
        headers={"Metadata": "true", "Accept": "application/json", "Accept-Encoding": "identity"},
    )
    with connection.getresponse() as response:
        if (
            response.status != 200
            or response.headers.get("Content-Encoding", "identity") != "identity"
        ):
            raise IdentityError("IMDS response rejected.")
        body = response.read(MAX_IMDS_BODY + 1)
        if len(body) > MAX_IMDS_BODY:
            raise IdentityError("IMDS response rejected.")
    return _TokenResponse(request, body)


class _TokenResponse(HttpResponse):
    def __init__(self, request, data: bytes):
        super().__init__(request, None)
        self.status_code = 200
        self.reason = "OK"
        self.content_type = "application/json"
        self.headers = {"Content-Type": self.content_type}
        self._data = data

    def body(self) -> bytes:
        return self._data


class ImdsTransport(HttpTransport):
    """Implement Azure Core's public HttpTransport API with a restricted endpoint."""

    def __init__(self, deadline: float):
        self.deadline = deadline
        self.sent = False

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def open(self):
        pass

    def close(self):
        pass

    def send(self, request, **kwargs):
        try:
            uri = urlsplit(request.url)
            pairs = parse_qsl(uri.query, strict_parsing=True, max_num_fields=2)
            if (
                self.sent
                or request.method != "GET"
                or uri.scheme != "http"
                or uri.netloc != IMDS
                or uri.path != TOKEN_PATH
                or "#" in request.url
                or len(pairs) != 2
                or dict(pairs) != PARAMS
                or request.headers.get("Metadata") != "true"
                or request.headers.get("Authorization") is not None
                or getattr(request, "content", None) not in (None, b"")
                or kwargs.get("proxies")
            ):
                raise ValueError
        except (AttributeError, ValueError):
            raise IdentityError("IMDS request refused.") from None
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise IdentityError("Identity deadline expired.")
        self.sent = True
        connection = http.client.HTTPConnection(IMDS, 80, timeout=min(2.0, remaining))
        try:
            return _read_response(connection, request)
        finally:
            connection.close()


def get_token(deadline: float, *, transport: HttpTransport | None = None) -> str:
    if unsafe_environment():
        raise IdentityError("Unsupported identity, proxy or trust environment.")
    if any(version(package) != release for package, release in SDK_VERSIONS.items()):
        raise IdentityError("Unsupported identity dependency versions.")
    if time.monotonic() >= deadline:
        raise IdentityError("Identity deadline expired.")
    with ManagedIdentityCredential(
        transport=transport if transport is not None else ImdsTransport(deadline),
        retry_total=0,
        connection_timeout=2,
        read_timeout=2,
        logging_enable=False,
    ) as credential:
        token = credential.get_token(SCOPE)
    if not acceptable_token(token.token) or token.expires_on <= time.time():
        raise IdentityError("Invalid identity response.")
    return token.token
