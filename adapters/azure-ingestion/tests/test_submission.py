"""Network-free tests of selected SDK, submission policy, and exec-based supervision."""

from __future__ import annotations

import base64
import hashlib
import http.client
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email.message import Message
from functools import partial
from textwrap import dedent
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
from azure.identity import CredentialUnavailableError
from sentinellite.reporting.telemetry import parse_telemetry_json
from test_offline_preview import NOW, TELEMETRY, config_json

from sentinellite_azure import identity, transport, worker
from sentinellite_azure.approval import approval_bytes, read_approval
from sentinellite_azure.config import parse_config
from sentinellite_azure.environment import unsafe_environment
from sentinellite_azure.mapping import _encode, build_snapshot
from sentinellite_azure.outcomes import Outcome
from sentinellite_azure.submission import retry_after, submit
from sentinellite_azure.telemetry_input import ValidationError

FAKE_TOKEN = "synthetic-test-token"
UPLOAD_AT_NOW = partial(transport.upload_once, monotonic=lambda: 0, now=lambda: NOW)
NO_NETWORK = """
import sys
def deny_network(event, args):
    if event.startswith("socket."):
        raise AssertionError("Network forbidden in spawned tests")
sys.addaudithook(deny_network)
"""


@pytest.fixture(autouse=True)
def network_tripwire(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("Network forbidden in submission tests")

    for attr in ("socket", "create_connection", "getaddrinfo", "gethostbyname"):
        monkeypatch.setattr(socket, attr, forbidden)
    for key in tuple(os.environ):
        if unsafe_environment({key: ""}):
            monkeypatch.delenv(key)


@pytest.fixture
def snapshot():
    return build_snapshot(parse_telemetry_json(json.dumps(TELEMETRY)), parse_config(config_json()))


class FakeResponse:
    def __init__(self, status, body=b""):
        self.status = status
        self.headers = Message()
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, count):
        assert self.body is not None
        return self.body[:count]


@pytest.mark.parametrize("status", [200, 302, 404])
def test_exact_sdk_uses_only_fixed_system_assigned_imds(monkeypatch, status):
    calls = []
    body = json.dumps(
        {
            "access_token": FAKE_TOKEN,
            "expires_in": 3600,
            "token_type": "Bearer",
            "resource": "https://monitor.azure.com",
        }
    ).encode()

    class FakeConnection:
        def __init__(self, host, port, *, timeout):
            assert host == "169.254.169.254" and port == 80
            assert 0 < timeout <= 2.0

        def request(self, method, path, *, headers):
            calls.append((method, path, headers))

        def getresponse(self):
            return FakeResponse(status, body)

        def close(self):
            calls.append("closed")

    monkeypatch.setattr(http.client, "HTTPConnection", FakeConnection)
    if status == 200:
        assert identity.get_token(time.monotonic() + 3) == FAKE_TOKEN
    else:
        with pytest.raises(CredentialUnavailableError):
            identity.get_token(time.monotonic() + 3)
    (method, path, headers), closed = calls
    assert method == "GET" and urlsplit(path).path == "/metadata/identity/oauth2/token"
    assert parse_qs(urlsplit(path).query) == {
        "api-version": ["2018-02-01"],
        "resource": ["https://monitor.azure.com"],
    }
    assert headers["Metadata"] == "true" and "Authorization" not in headers
    assert closed == "closed"


def test_https_transport_rejects_unauthorized_route_and_header_injection(snapshot):
    changed = replace(
        snapshot, destination=replace(snapshot.destination, origin="https://bad.invalid")
    )
    for candidate, token in ((changed, FAKE_TOKEN), (snapshot, "synthetic\r\nInjected: x")):
        with pytest.raises(transport.PreSendFailure) as error:
            UPLOAD_AT_NOW(candidate, token, 10)
        assert not error.value.transient


@pytest.mark.parametrize(
    "override",
    [
        "IDENTITY_ENDPOINT",
        "IDENTITY_HEADER",
        "IDENTITY_SERVER_THUMBPRINT",
        "IMDS_ENDPOINT",
        "MSI_ENDPOINT",
        "MSI_SECRET",
        "AZURE_FEDERATED_TOKEN_FILE",
        "AZURE_CLIENT_ID",
        "AZURE_TENANT_ID",
        "AZURE_AUTHORITY_HOST",
        "AZURE_POD_IDENTITY_AUTHORITY_HOST",
        "AZURE_TOKEN_CREDENTIALS",
        "AZURE_KUBERNETES_TOKEN_PROXY",
        "hTTp_PrOxY",
        "https_proxy",
        "ALL_PROXY",
        "no_proxy",
        "REQUESTS_CA_BUNDLE",
        "SSL_CERT_FILE",
        "SSLKEYLOGFILE",
        "NETRC",
        "OPENSSL_CONF",
        "MSAL_FORCE_REGION",
    ],
)
def test_unsupported_ambient_settings_block_sdk_construction(monkeypatch, override):
    monkeypatch.setenv(override, "")
    monkeypatch.setattr(
        identity, "ManagedIdentityCredential", lambda **_: pytest.fail("constructed")
    )
    with pytest.raises(identity.IdentityError, match="Unsupported"):
        identity.get_token(time.monotonic() + 2)


@pytest.mark.parametrize(
    ("method", "url", "headers", "options"),
    [
        ("POST", "http://169.254.169.254/metadata/identity/oauth2/token", {}, {}),
        ("GET", "http://localhost/metadata/identity/oauth2/token", {}, {}),
        ("GET", "http://169.254.169.254:80/metadata/identity/oauth2/token", {}, {}),
        ("GET", "http://169.254.169.254/metadata/instance", {}, {}),
        ("GET", "http://169.254.169.254/metadata/identity/oauth2/token?client_id=x", {}, {}),
        ("GET", "http://169.254.169.254/metadata/identity/oauth2/token?resource=wrong", {}, {}),
        (
            "GET",
            "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://monitor.azure.com",
            {"Metadata": "true", "Authorization": FAKE_TOKEN},
            {},
        ),
        (
            "GET",
            "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://monitor.azure.com",
            {"Metadata": "true"},
            {"proxies": {"http": "wrong"}},
        ),
    ],
)
def test_imds_transport_fails_closed_on_unapproved_requests(method, url, headers, options):
    from azure.core.rest import HttpRequest

    guarded = identity.ImdsTransport(time.monotonic() + 3)
    with pytest.raises(identity.IdentityError, match="IMDS request refused"):
        guarded.send(HttpRequest(method, url, headers=headers), **options)


def test_approval_round_trip_checks_entire_binding(snapshot):
    encoded = approval_bytes(snapshot)
    assert read_approval(encoded, hashlib.sha256(encoded).hexdigest()) == snapshot
    for key, value in (
        ("uri", "https://wrong.invalid"),
        ("export_id", "22222222-2222-4222-8222-222222222222"),
        ("exported_at", "2026-11-28T00:00:01Z"),
        ("wire", base64.b64encode(b"bad gzip").decode()),
        ("alert_count", True),
        ("groups_bytes", 0),
        ("unexpected", "synthetic"),
    ):
        changed = _encode({**json.loads(encoded), key: value})
        with pytest.raises(ValidationError):
            read_approval(changed, hashlib.sha256(changed).hexdigest())
    changed_destination = replace(
        snapshot, destination=replace(snapshot.destination, managed_identity_principal_id="2" * 36)
    )
    with pytest.raises(ValidationError):
        approval_bytes(changed_destination)


@pytest.mark.parametrize("failure", [None, "connect", "partial", "timeout"])
def test_https_exchange_has_exact_verified_destination_and_bounds(monkeypatch, snapshot, failure):
    calls = []

    class FakeConnection:
        def __init__(self, host, port, *, context, timeout):
            target = urlsplit(snapshot.destination.upload_uri)
            assert host == target.hostname and port == 443 and 0 < timeout <= 5
            assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
            self.sock = self

        def connect(self):
            if failure == "connect":
                raise ConnectionRefusedError("private detail")

        def settimeout(self, value):
            assert 0 < value <= 15

        def request(self, method, path, *, body, headers):
            calls.append((method, path, body, headers))
            if failure == "partial":
                raise BrokenPipeError("private detail")

        def getresponse(self):
            if failure == "timeout":
                raise TimeoutError("private detail")
            return FakeResponse(302, None)  # Calling read would fail the test.

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConnection)
    if failure == "connect":
        with pytest.raises(transport.PreSendFailure) as error:
            UPLOAD_AT_NOW(snapshot, FAKE_TOKEN, 10)
        assert error.value.transient and not calls
        return
    if failure:
        with pytest.raises(transport.UncertainTransmission) as error:
            UPLOAD_AT_NOW(snapshot, FAKE_TOKEN, 10)
        assert "private detail" not in str(error.value)
    else:
        assert UPLOAD_AT_NOW(snapshot, FAKE_TOKEN, 10).status == 302
    ((method, path, body, headers),) = calls
    assert method == "POST" and path == snapshot.destination.upload_uri.split(".com", 1)[1]
    assert body == snapshot.wire_body
    assert headers == {
        "Authorization": f"Bearer {FAKE_TOKEN}",
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
        "Accept": "application/json",
    }


@pytest.mark.parametrize(
    ("failure", "prior", "outcome"),
    [
        (None, None, Outcome.ACCEPTED),
        ("freshness", None, Outcome.NOT_ATTEMPTED),
        ("deadline", None, Outcome.NOT_ATTEMPTED),
        ("freshness", "connect", Outcome.NOT_ATTEMPTED),
        ("freshness", 429, Outcome.REJECTED),
        ("deadline", 429, Outcome.REJECTED),
    ],
)
def test_post_connect_gate(monkeypatch, snapshot, failure, prior, outcome):
    now = datetime.fromisoformat(snapshot.exported_at) + timedelta(hours=24, seconds=-1)
    elapsed = 1.0
    connection = Mock()

    def connect():
        nonlocal now, elapsed
        elapsed += 9 if failure == "deadline" else 2
        if failure == "freshness":
            now += timedelta(seconds=2)

    connection.connect.side_effect = connect
    connection.getresponse.return_value = FakeResponse(204)
    connections = [connection]
    if prior is not None:
        first = Mock()
        if prior == "connect":
            first.connect.side_effect = ConnectionRefusedError
        else:
            first.getresponse.return_value = FakeResponse(prior)
            first.getresponse.return_value.headers["Retry-After"] = "0"
        connections.insert(0, first)
    factory = Mock(side_effect=connections)
    monkeypatch.setattr(http.client, "HTTPSConnection", factory)

    assert (
        submit(
            snapshot,
            approval_bytes(snapshot),
            FAKE_TOKEN,
            10,
            transport.upload_once,
            lambda: True,
            monotonic=lambda: elapsed,
            now=lambda: now,
        )
        is outcome
    )
    assert factory.call_count == len(connections)
    for opened in connections:
        opened.close.assert_called_once_with()
    if prior == 429:
        first.request.assert_called_once()
    if prior == "connect":
        first.request.assert_not_called()
    if failure:
        connection.request.assert_not_called()
        connection.getresponse.assert_not_called()
        connection.sock.settimeout.assert_not_called()
    else:
        connection.request.assert_called_once()
        connection.sock.settimeout.assert_called_once_with(7)


@pytest.mark.parametrize(
    ("statuses", "outcome", "total"),
    [
        ([204], Outcome.ACCEPTED, 1),
        ([400], Outcome.REJECTED, 1),
        ([401], Outcome.REJECTED, 1),
        ([403], Outcome.REJECTED, 1),
        ([413], Outcome.REJECTED, 1),
        ([500, 400], Outcome.UNKNOWN, 1),
        ([200], Outcome.UNKNOWN, 1),
        ([302], Outcome.UNKNOWN, 1),
        ([429, 429, 429, 204], Outcome.REJECTED, 3),
        ([429, 204], Outcome.ACCEPTED, 2),
        ([429, 403], Outcome.REJECTED, 2),
        ([429, "partial", 403], Outcome.UNKNOWN, 2),
        (["pre", "pre", "pre", 204], Outcome.NOT_ATTEMPTED, 3),
        (["partial", 403], Outcome.UNKNOWN, 1),
    ],
)
def test_submission_state_machine_and_identical_retries(snapshot, statuses, outcome, total):
    calls = []

    def exchange(approval, token, deadline, *, monotonic, now):
        state = statuses[len(calls)]
        assert deadline - monotonic() == 9 and now() == NOW
        calls.append((approval.wire_body, approval.export_id, token))
        if state == "pre":
            raise transport.PreSendFailure(transient=True)
        if state == "partial":
            raise transport.UncertainTransmission
        return transport.UploadResponse(state, "0")

    assert (
        submit(
            snapshot,
            approval_bytes(snapshot),
            FAKE_TOKEN,
            10,
            exchange,
            lambda: True,
            monotonic=lambda: 1,
            now=lambda: NOW,
        )
        is outcome
    )
    assert len(calls) == total
    assert len(set(calls)) == 1


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, 1),
        ("0", 0),
        ("30", 30),
        ("31", None),
        ("9" * 1000, None),
        ("-1", None),
        ("1.5", None),
        ("\n1", None),
        ("Sat, 28 Nov 2026 00:00:02 GMT", 2),
    ],
)
def test_retry_after_is_bounded(value, expected):
    assert retry_after(value, NOW) == expected


@pytest.mark.parametrize(
    "failure", ["expired", "excessive", "early-deadline", "invalid", "permission"]
)
def test_retry_checks_time_snapshot_and_permission(snapshot, failure):
    state = {"offset": timedelta(), "mono": 1, "calls": 0}
    approved = approval_bytes(snapshot)

    def exchange(_approval, _token, _deadline, **_clocks):
        state["calls"] += 1
        delay = "99" if failure == "excessive" else "15" if failure == "early-deadline" else "1"
        return transport.UploadResponse(429, delay)

    def wait(_delay):
        state["offset"] = timedelta(hours=25)
        state["mono"] = 2

    if failure == "invalid":
        snapshot = replace(
            snapshot, destination=replace(snapshot.destination, origin="https://bad.invalid")
        )
    assert submit(
        snapshot,
        approved,
        FAKE_TOKEN,
        10,
        exchange,
        lambda: failure != "permission",
        sleep=wait,
        monotonic=lambda: state["mono"],
        now=lambda: NOW + state["offset"],
    ) is (Outcome.NOT_ATTEMPTED if failure in {"invalid", "permission"} else Outcome.REJECTED)
    assert state["calls"] == (0 if failure in {"invalid", "permission"} else 1)


def _run_child(body: str, *, approval=b"approval", seconds=1.0):
    source = NO_NETWORK + "\n" + dedent(body)
    return worker._supervise(
        [sys.executable, "-IB", "-c", source],
        approval,
        time.monotonic() + seconds,
    )


@pytest.mark.parametrize(
    ("body", "outcome"),
    [
        ("sys.stdin.buffer.readline(); sys.exit(1)", Outcome.NOT_ATTEMPTED),
        (
            "sys.stdin.buffer.readline(); print('result api-accepted', flush=True)",
            Outcome.NOT_ATTEMPTED,
        ),
        ("sys.stdin.buffer.readline(); print('incorrect', flush=True)", Outcome.NOT_ATTEMPTED),
        (
            "sys.stdin.buffer.readline(); print('result credential-acquisition-failed', flush=True)",
            Outcome.CREDENTIAL_FAILED,
        ),
        (
            "sys.stdin.buffer.readline(); print('ready', flush=True); assert sys.stdin.buffer.read(1) == b'1'; print('result api-accepted', flush=True)",
            Outcome.ACCEPTED,
        ),
        (
            "sys.stdin.buffer.readline(); print('ready', flush=True); sys.stdin.buffer.read(1); sys.exit(2)",
            Outcome.UNKNOWN,
        ),
        (
            "sys.stdin.buffer.readline(); print('ready', flush=True); sys.stdin.buffer.read(1); print('result api-accepted'); print('extra')",
            Outcome.UNKNOWN,
        ),
        ("sys.stdin.buffer.readline(); print('x' * 1000, flush=True)", Outcome.NOT_ATTEMPTED),
    ],
)
def test_spawned_worker_frames_and_conservative_outcomes(body, outcome):
    assert _run_child(body) is outcome


@pytest.mark.parametrize("ready", [False, True])
def test_blocked_worker_timeout_escalates_and_reaps(tmp_path, ready):
    marker = tmp_path / "pid"
    start = time.monotonic()
    outcome = _run_child(
        f"""
        import os, signal, time
        from pathlib import Path
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        sys.stdin.buffer.readline()
        Path({str(marker)!r}).write_text(str(os.getpid()))
        if {ready!r}:
            print("ready", flush=True)
            assert sys.stdin.buffer.read(1) == b"1"
        time.sleep(30)
        """,
        seconds=1.1,
    )
    assert outcome is (Outcome.UNKNOWN if ready else Outcome.NOT_ATTEMPTED)
    assert time.monotonic() - start < 1.6
    with pytest.raises(ProcessLookupError):
        os.kill(int(marker.read_text()), 0)


def test_worker_start_failure_and_already_expired(monkeypatch):
    def fail(*_args, **_kwargs):
        raise OSError("startup failure")

    monkeypatch.setattr(subprocess, "Popen", fail)
    assert _run_child("") is Outcome.NOT_ATTEMPTED
    assert _run_child("", seconds=-1) is Outcome.NOT_ATTEMPTED


@pytest.mark.parametrize(
    ("may_send", "exchange_result", "during", "expected"),
    [
        (True, TimeoutError, "grace", Outcome.UNKNOWN),
        (False, TimeoutError, "grace", Outcome.NOT_ATTEMPTED),
        (True, TimeoutError, "terminate", Outcome.UNKNOWN),
        (True, TimeoutError, "reap", Outcome.UNKNOWN),
        (True, KeyboardInterrupt, "reap", Outcome.UNKNOWN),
        (True, Outcome.ACCEPTED, "terminate", Outcome.ACCEPTED),
        (True, Outcome.REJECTED, "reap", Outcome.REJECTED),
        (True, TimeoutError, "repeated-reap", Outcome.UNKNOWN),
        (True, TimeoutError, "close", Outcome.UNKNOWN),
    ],
)
def test_worker_cleanup_preserves_classified_outcome(
    monkeypatch, may_send, exchange_result, during, expected
):
    process = Mock()
    process.poll.return_value = None
    if during == "terminate":
        process.terminate.side_effect = KeyboardInterrupt
    elif during == "grace":
        process.wait.side_effect = [KeyboardInterrupt, 0]
    elif during in {"reap", "repeated-reap"}:
        last_wait = KeyboardInterrupt if during == "repeated-reap" else 0
        process.wait.side_effect = [
            subprocess.TimeoutExpired("worker", 0.15),
            KeyboardInterrupt,
            last_wait,
        ]
    elif during == "close":
        process.stdin.close.side_effect = KeyboardInterrupt

    def exchange(_process, _approved, _deadline, state):
        state[0] = may_send
        if isinstance(exchange_result, Outcome):
            return exchange_result
        raise exchange_result("private exchange detail")

    monkeypatch.setattr(subprocess, "Popen", Mock(return_value=process))
    monkeypatch.setattr(worker, "_exchange", exchange)
    assert worker._supervise(["unused"], b"approval", time.monotonic() + 1) is expected
    process.terminate.assert_called_once_with()
    assert process.kill.call_count == (0 if during == "close" else 1)
    assert (
        process.wait.call_count
        == {"terminate": 1, "grace": 2, "reap": 3, "repeated-reap": 3, "close": 1}[during]
    )
    assert all(0 <= wait.kwargs["timeout"] <= 1 for wait in process.wait.call_args_list)
    process.stdin.close.assert_called_once_with()
    process.stdout.close.assert_called_once_with()


def test_worker_boundary_rejects_tampered_approval_before_credentials(snapshot):
    approved = approval_bytes(snapshot)
    assert (
        worker.worker_run(
            io.BytesIO(approved + b"\n"),
            io.BytesIO(),
            "0" * 64,
            time.monotonic() + 3,
            lambda _: pytest.fail("credential reached"),
            lambda *_: pytest.fail("exchange reached"),
        )
        is Outcome.VALIDATION_FAILED
    )


def test_selected_worker_code_in_spawned_process_has_offline_tripwire(snapshot):
    fresh = replace(snapshot, exported_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
    telemetry = {**TELEMETRY, "exported_at": fresh.exported_at}
    approved = approval_bytes(
        build_snapshot(parse_telemetry_json(json.dumps(telemetry)), fresh.destination)
    )
    digest = hashlib.sha256(approved).hexdigest()
    source = NO_NETWORK + dedent(f"""
        import time
        from sentinellite_azure.worker import worker_run
        from sentinellite_azure.transport import UploadResponse
        def credential(deadline):
            assert deadline > time.monotonic()
            return "synthetic"
        def exchange(snapshot, token, deadline, *, monotonic, now):
            assert token == "synthetic" and deadline > monotonic()
            assert snapshot.is_fresh(now())
            assert snapshot.export_id == {snapshot.export_id!r}
            return UploadResponse(204)
        result = worker_run(sys.stdin.buffer, sys.stdout.buffer, {digest!r},
                            time.monotonic() + 3, credential, exchange)
        print("result " + result.value, flush=True)
    """)
    assert (
        worker._supervise(
            [sys.executable, "-IB", "-c", source],
            approved,
            time.monotonic() + 3,
        )
        is Outcome.ACCEPTED
    )


def test_invalid_environment_is_rejected_before_supervisor_spawn(monkeypatch, snapshot):
    class FixedDateTime(datetime):
        @classmethod
        def now(cls, _tz=None):
            return NOW

    monkeypatch.setattr(worker, "datetime", FixedDateTime)
    monkeypatch.setenv("hTTps_ProXY", "private-proxy-value")
    monkeypatch.setattr(worker, "_supervise", lambda *_: pytest.fail("spawned"))
    assert worker.supervise(approval_bytes(snapshot), time.monotonic()) is Outcome.CREDENTIAL_FAILED


def test_child_watchdog_fails_closed_without_expected_parent():
    code = (
        NO_NETWORK
        + """
import time
from sentinellite_azure.worker import _guard_worker
_guard_worker(-1, time.monotonic() + 5)
"""
    )
    result = subprocess.run(
        [sys.executable, "-IB", "-c", code],
        capture_output=True,
        env={},
        timeout=2,
        check=False,
    )
    assert result.returncode == 1 and not result.stdout and not result.stderr


def test_worker_sanitizes_credential_failures(snapshot):
    fresh = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    telemetry = parse_telemetry_json(json.dumps({**TELEMETRY, "exported_at": fresh}))
    approved = approval_bytes(build_snapshot(telemetry, snapshot.destination))
    sink = io.BytesIO()

    def fail(_deadline):
        raise RuntimeError(FAKE_TOKEN)

    assert (
        worker.worker_run(
            io.BytesIO(approved + b"\n"),
            sink,
            hashlib.sha256(approved).hexdigest(),
            time.monotonic() + 2,
            fail,
            lambda *_: pytest.fail("exchange reached"),
        )
        is Outcome.CREDENTIAL_FAILED
    )
    assert not sink.getvalue()
