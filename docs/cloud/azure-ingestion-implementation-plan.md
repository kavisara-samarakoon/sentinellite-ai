# SentinelLite AI — Azure Ingestion Implementation Plan (SENT-C3)

The `sentinellite-azure-ingestion` development companion is implemented. Merge and
release require **separate MASTER authorization**. Live Azure validation and deployment
also require infrastructure, security, and cost authorization.

P03 preserved the reviewed design, corrected stored-record validation, and added the
offline preview. FU01 adds the restricted Azure Identity 1.27.0 and Azure Core 1.41.0 path,
explicit HTTPS submission, retry budget and supervised worker. The independent review
covered FU01. FU02 adds the post-connect gate, interruption-safe cleanup and installed
wheel checks. The FU02 offline matrix covers macOS ARM64. Independent FU02 acceptance,
remote Ubuntu CI, merge, release, deployment, live Azure and actual KQL remain pending.
See the [companion guide](../../adapters/azure-ingestion/README.md).

## Implementation Sequence & Measurable Acceptance Gates

| Stage | Scope | Measurable Acceptance Criteria |
| --- | --- | --- |
| **1. Separate Package & Provenance** | Build the telemetry-capable core and `adapters/azure-ingestion/` wheels from the candidate checkout. Public packaging awaits a separately authorized compatible core release. | Record source and both wheel hashes. Check installed metadata and module origins. The core source, metadata and wheel contain no Azure runtime dependency. The historical published `v1.3.0-beta` wheel predates telemetry support. |
| **2. Strict Input, Schema, & Freshness** | Descriptor-hardened `0o700`/`0o600` read (`<= 64 KiB`), `parse_telemetry_json()`, freshness check (`<= 24h` age, `<= +5m` skew), exact 6-field wire mapping (`<= 256 KiB` body, `<= 32 KiB` `Groups`, gzip-encoded). | Rejects alert reports, notification summaries and oversized fields/bodies. Preserves `ExportedAt` verbatim and flags stale or excessively future-dated exports as ineligible for send. |
| **3. Config, URL Binding, & Dry Run** | Strict `config_version == 1` descriptor read, exact origin + `*.ingest.monitor.azure.com` HTTPS/443 binding, fixed `api-version=2023-01-01`, default dry run. | Dry run performs zero network, DNS, IMDS, or credential calls (verified with monkeypatched socket/DNS/SDK guards). |
| **4. Immutable Approval & Env Hardening** | Interactive `--send` confirmation bound to immutable canonical request bytes + local SHA-256 + destination tuple; fail-closed env check (`IDENTITY_*`, `IMDS_ENDPOINT`, `MSI_*`, `AZURE_*`, proxies); `ManagedIdentityCredential()` only (public API, SDK source reviewed). | No re-read/remap after approval; noninteractive `--send` fails closed; mocked env-override, proxy, and unexpected-endpoint tests reject before credential use. |
| **5. State Machine, Deadlines, & Confidentiality** | Supervised 45s post-confirmation budget, post-TLS freshness and deadline checks, max 3 attempts, `204`-only `api-accepted`, bounded cleanup with outcome preservation, sanitized diagnostics. | Mocked tests cover all submission classifications, interrupted cleanup, post-connect gating and confidentiality. `query-visible-verified` remains an out-of-band analyst result. |
| **6. Packaging, Python 3.11/3.14, & Review** | Run the core, retained C2 prototype, C3 simulation and installed companion suites separately. The Ubuntu matrix installs fresh candidate wheels in an isolated environment outside the checkout. | Confirm module origins, installed metadata and isolated worker resolution, record resolver versions and hashes, and pass `pip check` after installing the companion. Remote CI and independent FU02 acceptance remain gates. |
| **7. Synthetic-Only Live Azure Validation** | ARM-SecNet pre-deployment verification, RBAC propagation verification, synthetic upload + unexecuted-until-then KQL checks (`azure-ingestion-queries.kql`), `_BilledSize`/`_IsBillable` & teardown evidence. | Verified conflict-free vs invalid-row KQL behavior, observed billing, RBAC revocation, and complete teardown verification. |

The reviewed dependency locks and wheel hashes cover macOS ARM64. Ubuntu CI uses
index resolution with the reviewed direct Identity, Core and MSAL pins and records
its installed selections. Exact Ubuntu dependency reproduction would require separately
approved platform-specific hash locks and compatible artifacts for both Python versions.
