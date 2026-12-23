"""Stable public outcomes for the CLI and bounded worker protocol."""

from enum import StrEnum


class Outcome(StrEnum):
    VALIDATION_FAILED = "validation-failed"
    DRY_RUN = "dry-run-completed"
    DECLINED = "operator-declined"
    CREDENTIAL_FAILED = "credential-acquisition-failed"
    NOT_ATTEMPTED = "transmission-not-attempted"
    REJECTED = "definite-submission-rejected"
    ACCEPTED = "api-accepted"
    UNKNOWN = "submission-outcome-unknown"

    @property
    def exit_code(self) -> int:
        return {
            self.VALIDATION_FAILED: 2,
            self.DRY_RUN: 0,
            self.DECLINED: 3,
            self.NOT_ATTEMPTED: 4,
            self.CREDENTIAL_FAILED: 5,
            self.REJECTED: 6,
            self.UNKNOWN: 7,
            self.ACCEPTED: 0,
        }[self]
