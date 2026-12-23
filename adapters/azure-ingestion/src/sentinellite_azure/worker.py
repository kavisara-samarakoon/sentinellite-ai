"""Isolated, bounded byte-stream protocol for the approved submission."""

from __future__ import annotations

import hashlib
import logging
import os
import selectors
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime

from sentinellite_azure.approval import MAX_APPROVAL_BYTES, read_approval
from sentinellite_azure.outcomes import Outcome
from sentinellite_azure.telemetry_input import ValidationError

EXECUTION_LIMIT = 45.0
CLEANUP_RESERVE = 0.5
READY = b"ready\n"
PERMIT = b"1"
MAX_RESULT_BYTES = 128
WORKER_RESULTS = frozenset(
    {
        Outcome.VALIDATION_FAILED,
        Outcome.CREDENTIAL_FAILED,
        Outcome.NOT_ATTEMPTED,
        Outcome.REJECTED,
        Outcome.ACCEPTED,
        Outcome.UNKNOWN,
    }
)


def worker_run(source, sink, approval_hash: str, deadline: float, credential, exchange) -> Outcome:
    try:
        line = source.readline(MAX_APPROVAL_BYTES + 2)
        if not line.endswith(b"\n"):
            return Outcome.VALIDATION_FAILED
        approved = line[:-1]
        snapshot = read_approval(approved, approval_hash)
        if not snapshot.is_fresh(datetime.now(UTC)) or time.monotonic() >= deadline:
            return Outcome.NOT_ATTEMPTED
    except (ValidationError, OSError):
        return Outcome.VALIDATION_FAILED

    try:
        token = credential(deadline)
    except Exception:  # noqa: BLE001 - SDK errors cannot cross the confidential worker boundary.
        return Outcome.CREDENTIAL_FAILED

    def permit():
        sink.write(READY)
        sink.flush()
        return source.read(1) == PERMIT

    from sentinellite_azure.submission import submit

    return submit(snapshot, approved, token, deadline, exchange, permit)


def _decode_result(payload: bytes, may_send: bool) -> Outcome:
    if not payload.startswith(b"result ") or not payload.endswith(b"\n"):
        raise ValueError
    outcome = Outcome(payload[7:-1].decode("ascii"))
    if outcome not in WORKER_RESULTS:
        raise ValueError
    if not may_send and outcome in {Outcome.ACCEPTED, Outcome.REJECTED, Outcome.UNKNOWN}:
        raise ValueError
    if may_send and outcome in {Outcome.CREDENTIAL_FAILED, Outcome.VALIDATION_FAILED}:
        raise ValueError
    return outcome


def _exchange(process, approved: bytes, deadline: float, state: list[bool]) -> Outcome:
    outgoing = memoryview(approved + b"\n")
    incoming = bytearray()
    result = None
    with selectors.DefaultSelector() as poll:
        os.set_blocking(process.stdin.fileno(), False)
        os.set_blocking(process.stdout.fileno(), False)
        poll.register(process.stdin, selectors.EVENT_WRITE, "input")
        poll.register(process.stdout, selectors.EVENT_READ, "output")
        while time.monotonic() < deadline:
            for key, _event in poll.select(max(0.0, deadline - time.monotonic())):
                if key.data == "input":
                    sent = os.write(key.fd, outgoing[:65536])
                    outgoing = outgoing[sent:]
                    if not outgoing:
                        poll.unregister(process.stdin)
                    continue
                received = os.read(key.fd, MAX_RESULT_BYTES + 1)
                if not received:
                    if (
                        result is None
                        or incoming
                        or process.wait(timeout=max(0.0, deadline - time.monotonic())) != 0
                    ):
                        raise ValueError
                    return result
                incoming.extend(received)
                if len(incoming) > MAX_RESULT_BYTES:
                    raise ValueError
                while b"\n" in incoming:
                    line, _, tail = incoming.partition(b"\n")
                    incoming = bytearray(tail)
                    if result is not None:
                        raise ValueError
                    if line + b"\n" == READY:
                        if state[0] or outgoing or time.monotonic() >= deadline:
                            raise ValueError
                        # Classify loss conservatively BEFORE granting the worker
                        # permission to invoke any possibly transmitting transport.
                        state[0] = True
                        if os.write(process.stdin.fileno(), PERMIT) != 1:
                            raise ValueError
                    else:
                        result = _decode_result(bytes(line) + b"\n", state[0])
    raise TimeoutError


def _cleanup(process, deadline: float) -> None:
    try:
        try:
            if process.poll() is not None:
                return
        except KeyboardInterrupt:
            pass  # The child may still be running.
        try:
            process.terminate()
            process.wait(timeout=min(0.15, max(0.0, deadline - time.monotonic())))
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            try:
                process.kill()
            except (ProcessLookupError, KeyboardInterrupt):
                pass
        except ProcessLookupError:
            pass
        else:
            return
        # Reap even if signaling was interrupted. Allow one more wait if
        # reaping itself is interrupted, using the same deadline.
        for _ in range(2):
            try:
                process.wait(timeout=max(0.0, deadline - time.monotonic()))
            except KeyboardInterrupt:
                continue
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass
            break
    finally:
        for pipe in (process.stdin, process.stdout):
            try:
                pipe.close()
            except (OSError, KeyboardInterrupt):
                pass


def _supervise(command, approved: bytes, deadline: float) -> Outcome:
    effective = deadline - CLEANUP_RESERVE
    if time.monotonic() >= effective:
        return Outcome.NOT_ATTEMPTED
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={},
            start_new_session=True,
            close_fds=True,
        )
    except (OSError, KeyboardInterrupt):
        return Outcome.NOT_ATTEMPTED
    state = [False]
    try:
        return _exchange(process, approved, effective, state)
    except (OSError, ValueError, subprocess.TimeoutExpired, KeyboardInterrupt):
        return Outcome.UNKNOWN if state[0] else Outcome.NOT_ATTEMPTED
    finally:
        try:
            _cleanup(process, deadline)
        except KeyboardInterrupt:
            pass  # An interrupt between cleanup operations must preserve the result.


def supervise(approved: bytes, started: float) -> Outcome:
    deadline = started + EXECUTION_LIMIT
    if len(approved) > MAX_APPROVAL_BYTES:
        return Outcome.VALIDATION_FAILED
    digest = hashlib.sha256(approved).hexdigest()
    try:
        snapshot = read_approval(approved, digest)
    except ValidationError:
        return Outcome.VALIDATION_FAILED
    if not snapshot.is_fresh(datetime.now(UTC)) or time.monotonic() >= deadline - CLEANUP_RESERVE:
        return Outcome.NOT_ATTEMPTED
    from sentinellite_azure.environment import unsafe_environment

    if unsafe_environment():
        return Outcome.CREDENTIAL_FAILED
    command = [
        sys.executable,
        "-IB",
        "-m",
        "sentinellite_azure.worker",
        digest,
        str(deadline - CLEANUP_RESERVE),
        str(os.getpid()),
    ]
    return _supervise(command, approved, deadline)


def _guard_worker(parent: int, deadline: float) -> None:
    while os.getppid() == parent:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.1, remaining))
    os._exit(1)


def main() -> None:
    logging.disable(logging.CRITICAL)
    digest, raw_deadline, parent = sys.argv[1:]
    deadline = float(raw_deadline)
    if os.getppid() != int(parent) or time.monotonic() >= deadline:
        return
    threading.Thread(target=_guard_worker, args=(int(parent), deadline), daemon=True).start()
    from sentinellite_azure.transport import upload_once

    def credential(limit):
        from sentinellite_azure.identity import get_token

        return get_token(limit)

    result = worker_run(
        sys.stdin.buffer, sys.stdout.buffer, digest, deadline, credential, upload_once
    )
    sys.stdout.buffer.write(b"result " + result.value.encode("ascii") + b"\n")
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
