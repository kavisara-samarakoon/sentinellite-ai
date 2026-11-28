# SentinelLite AI — Azure Ingestion Implementation Plan (SENT-C3)

Production implementation of `adapters/azure-ingestion/` (`sentinellite-azure-ingestion`)
requires **separate MASTER authorization** beyond SENT-C3-P01/FU01. Live Azure validation
additionally requires separate infrastructure, security, and cost authorization.

## Implementation Sequence & Measurable Acceptance Gates

| Stage | Scope | Measurable Acceptance Criteria |
| --- | --- | --- |
| **1. Separate Package & Provenance** | Create `adapters/azure-ingestion/` (`sentinellite-azure` CLI). Offline dev uses an isolated core wheel built from accepted SENT-C2 source (recording SHA-256 & provenance, distinct from published `v1.3.0-beta`); public packaging awaits a separately authorized compatible core release. | Root `pyproject.toml`, core `src/sentinellite/`, and core wheel remain Azure-free; public `v1.3.0-beta` wheel is never treated as telemetry-capable. |
| **2. Strict Input, Schema, & Freshness** | Descriptor-hardened `0o700`/`0o600` read (`<= 64 KiB`), `parse_telemetry_json()`, freshness check (`<= 24h` age, `<= +5m` skew), exact 6-field wire mapping (`<= 256 KiB` body, `<= 32 KiB` `Groups`, gzip-encoded). | Rejects alert reports, notification summaries, stale/future exports, and oversized fields/bodies; preserves `ExportedAt` verbatim. |
| **3. Config, URL Binding, & Dry Run** | Strict `config_version == 1` descriptor read, exact origin + `*.ingest.monitor.azure.com` HTTPS/443 binding, fixed `api-version=2023-01-01`, default dry run. | Dry run performs zero network, DNS, IMDS, or credential calls (verified with monkeypatched socket/DNS/SDK guards). |
| **4. Immutable Approval & Env Hardening** | Interactive `--send` confirmation bound to immutable canonical request bytes + local SHA-256 + destination tuple; fail-closed env check (`IDENTITY_*`, `IMDS_ENDPOINT`, `MSI_*`, `AZURE_*`, proxies); `ManagedIdentityCredential()` only (public API, SDK source reviewed). | No re-read/remap after approval; noninteractive `--send` fails closed; mocked env-override, proxy, and unexpected-endpoint tests reject before credential use. |
| **5. State Machine, Deadlines, & Confidentiality** | 45s post-confirmation budget (with documented cancellable worker boundary for hard deadline), max 3 attempts, `204`-only `api-accepted` (treating unexpected `200` as `submission-outcome-unknown`), sanitized diagnostics. | Mocked HTTP/SDK tests cover all 9 states (`validation-failed` through `query-visible-verified`), deadline exhaustion, prior-uncertainty preservation, and zero token/payload leakage. |
| **6. Packaging, Python 3.11/3.14, & Review** | Adapter Ruff, pytest suite, wheel build, isolated install on Python 3.11 & 3.14, independent security review. | Zero broken requirements (`pip check`), all adapter tests pass, independent review sign-off before cloud testing. |
| **7. Synthetic-Only Live Azure Validation** | ARM-SecNet pre-deployment verification, RBAC propagation verification, synthetic upload + unexecuted-until-then KQL checks (`azure-ingestion-queries.kql`), `_BilledSize`/`_IsBillable` & teardown evidence. | Verified conflict-free vs invalid-row KQL behavior, observed billing, RBAC revocation, and complete teardown verification. |
