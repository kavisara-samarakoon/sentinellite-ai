# SENT-C3 Design Fixtures & Offline Validation Evidence

This directory contains **design-only** synthetic telemetry fixtures, separated wire-request
(6-field) vs transformed-storage (7-field) Azure mapping examples, fixed-clock freshness
boundary cases, and duplicate/conflict/invalid-record KQL simulation fixtures for
SENT-C3-P01 / FU01.

- **Outside production scope:** `experiments/sent_c3/` is not part of `src/sentinellite/`
  and is never packaged into `sentinellite-ai`.
- **Zero cloud/network dependencies:** No Azure SDK, no HTTP client, no credentials, and
  no network calls.
- **Synthetic only & unexecuted against live Azure:** All KQL outcomes are offline
  design expectations; live KQL execution awaits authorized Azure provisioning.
