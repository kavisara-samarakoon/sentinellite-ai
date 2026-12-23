"""Single application-controlled upload retry budget."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from sentinellite_azure.approval import approval_bytes
from sentinellite_azure.outcomes import Outcome
from sentinellite_azure.telemetry_input import ValidationError
from sentinellite_azure.transport import PreSendFailure, UncertainTransmission

MAX_ATTEMPTS = 3
MAX_RETRY_DELAY = 30
DEFINITE_HTTP_REJECTIONS = {400, 401, 403, 413}


def retry_after(value: str | None, now: datetime) -> float | None:
    if value is None:
        return 1.0
    if len(value) > 64:
        return None
    if re.fullmatch(r"[0-9]{1,3}", value):
        delay = float(value)
    elif re.fullmatch(r"[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9:]{8} GMT", value):
        try:
            date = parsedate_to_datetime(value)
            if date.tzinfo is None or date.utcoffset() is None:
                return None
            delay = max(0.0, (date - now).total_seconds())
        except (TypeError, ValueError, OverflowError):
            return None
    else:
        return None
    return delay if delay <= MAX_RETRY_DELAY else None


def submit(
    snapshot,
    approved: bytes,
    token: str,
    deadline: float,
    exchange,
    permission,
    *,
    monotonic=time.monotonic,
    now=lambda: datetime.now(UTC),
    sleep=time.sleep,
) -> Outcome:
    outcome = Outcome.NOT_ATTEMPTED
    for attempt in range(MAX_ATTEMPTS):
        try:
            if approval_bytes(snapshot) != approved or not snapshot.is_fresh(now()):
                return outcome
        except ValidationError:
            return outcome
        remaining = deadline - monotonic()
        if remaining <= 0:
            return outcome
        if attempt == 0:
            if not permission():
                return outcome
            try:
                if approval_bytes(snapshot) != approved:
                    return outcome
            except ValidationError:
                return outcome
        # The supervisor grants permission once. Recheck after the blocking wait.
        remaining = deadline - monotonic()
        if remaining <= 0 or not snapshot.is_fresh(now()):
            return outcome
        try:
            response = exchange(snapshot, token, deadline, monotonic=monotonic, now=now)
        except PreSendFailure as error:
            if not error.transient:
                return outcome
            delay = 0.0
        except UncertainTransmission:
            return Outcome.UNKNOWN
        else:
            if response.status == 204:
                return Outcome.ACCEPTED
            if response.status in DEFINITE_HTTP_REJECTIONS:
                return Outcome.REJECTED
            if response.status != 429:
                return Outcome.UNKNOWN
            outcome = Outcome.REJECTED
            delay = retry_after(response.retry_after, now())
        if attempt + 1 >= MAX_ATTEMPTS or delay is None or delay >= deadline - monotonic():
            return outcome
        if delay:
            sleep(delay)
    return outcome
