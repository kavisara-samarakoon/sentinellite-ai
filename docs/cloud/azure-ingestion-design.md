# SentinelLite AI — Secure Azure Ingestion Architecture & Offline Adapter Design (SENT-C3)

> [!NOTE]
> This is a **design specification only**. No production Azure adapter, Azure SDK dependency,
> HTTP uploader, credential acquisition, or Terraform/ARM deployment is implemented in
> SentinelLite AI during SENT-C3-P01 / FU01.

## 1. Official Microsoft References & Verified Requirements

Primary Microsoft Learn and Azure SDK Python references accessed **2026-11-28**:

| Topic | Verified Requirement / Limit | Primary Reference |
| --- | --- | --- |
| Logs Ingestion Upload REST API | `POST {endpoint}/dataCollectionRules/{dcrImmutableId}/streams/{stream}?api-version=2023-01-01`; `Content-Encoding: gzip` required; documented success status is **`204 No Content`**. | [Logs Ingestion Upload API (`2023-01-01`)](https://learn.microsoft.com/en-us/rest/api/ingestion/upload/upload?view=rest-ingestion-2023-01-01) |
| Logs Ingestion overview & limits | Max **1 MB** per API call (compressed or uncompressed); max **64 KB** per field value (truncated above 64 KB); per-DCR limits of **12,000 requests/min** and **2 GB/min**. | [Logs Ingestion API overview](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview), [Service limits](https://learn.microsoft.com/en-us/azure/azure-monitor/service-limits) |
| DCR structure & transforms | Management resource `Microsoft.Insights/dataCollectionRules` (`apiVersion` `2023-03-11` for `kind: "Direct"` auto-provisioning `endpoints.logsIngestion`, distinct from ingestion API `2023-01-01`); `transformKql` supports `todatetime()`, `toint()`, `tostring()`, `parse_json()`. | [DCR structure](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-rule-structure), [Supported DCR KQL](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-transformations-kql) |
| Auth audience & Python SDK | Resource audience `https://monitor.azure.com`; SDK scope `https://monitor.azure.com/.default`. `ManagedIdentityCredential` dispatches backends by environment variables (`IDENTITY_ENDPOINT`, `IMDS_ENDPOINT`, `MSI_ENDPOINT`, `AZURE_FEDERATED_TOKEN_FILE`, etc.); IMDS pipeline defaults (`retry_total=5`, `retry_backoff_max=60`, `2.5` for `410`). | [Azure Monitor REST API index](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/azure-monitor-rest-api-index), [ManagedIdentityCredential](https://learn.microsoft.com/en-us/python/api/azure-identity/azure.identity.managedidentitycredential), [managed_identity.py](https://github.com/Azure/azure-sdk-for-python/blob/main/sdk/identity/azure-identity/azure/identity/_credentials/managed_identity.py), [azure-identity CHANGELOG](https://github.com/Azure/azure-sdk-for-python/blob/main/sdk/identity/azure-identity/CHANGELOG.md) |
| Azure Monitor RBAC | Built-in role **Monitoring Metrics Publisher** (`3913510d-42f4-4e42-8a64-420c390055eb`) scoped to target DCR; propagation can take up to **30 minutes** (must be verified rather than assumed). | [Azure Monitor built-in roles](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/monitor) |
| Python Ingestion SDK | `azure.monitor.ingestion.LogsIngestionClient` chunks lists at `<= 1 MB` gzipped and uses Azure Core retries + `on_error`. | [Python LogsIngestionClient](https://learn.microsoft.com/en-us/python/api/azure-monitor-ingestion/azure.monitor.ingestion.logsingestionclient) |
| `TimeGenerated` & KQL | Platform discards/replaces `TimeGenerated` older than **2 days** or > **1 day in the future** with `_TimeReceived`; `dynamic_to_json()` produces canonical JSON strings for `dynamic`. | [Azure ingestion time](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-ingestion-time), [KQL dynamic_to_json()](https://learn.microsoft.com/en-us/kusto/query/dynamic-to-json-function) |
| Costs, retention, daily cap | Analytics custom tables (`*_CL`, `Microsoft.OperationalInsights/workspaces/tables@2022-10-01`) include 31 days retention; daily cap is a spike safeguard, not a hard spending limit. | [Cost logs](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/cost-logs), [Retention](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-retention-configure), [Daily cap](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/daily-cap) |

> [!IMPORTANT]
> Microsoft sample code using client secrets or `DefaultAzureCredential` is **not** an
> approved SentinelLite authentication pattern.

## 2. Separate Companion Architecture & Exact Core Compatibility (F01)

- **Packaging isolation:** Future companion distribution `sentinellite-azure-ingestion` lives
  under `adapters/azure-ingestion/` (`sentinellite-azure` CLI) with its own `pyproject.toml`,
  dependency lifecycle, and tests. Root `pyproject.toml` and `src/sentinellite/` remain
  100% offline-only with zero Azure imports or dependencies.
- **Two-stage core compatibility & provenance (F01):**
  1. **Offline development stage:** Uses an isolated core wheel built from the exact
     accepted SENT-C2 source revision, recording exact source commit SHA, wheel SHA-256,
     package metadata, and installed-module provenance. A development wheel may still carry
     historical version metadata (e.g., `1.3.0b0`) without being the historical published
     `v1.3.0-beta` GitHub artifact; these must never be conflated.
  2. **Public companion packaging stage:** Requires a separately authorized compatible core
     release and an explicitly reviewed dependency constraint. Never download the published
     `v1.3.0-beta` wheel as a telemetry-capable dependency (it predates
     `sentinellite.reporting.telemetry`).
- **Contract reuse:** Imports `parse_telemetry_json()` and `serialize_telemetry_json()` from
  `sentinellite.reporting.telemetry`, reading saved `0o600` telemetry files inside `0o700`
  owner-owned dirs via `O_RDONLY | O_NONBLOCK | O_NOFOLLOW` + `fstat` (`<= 64 KiB`).
- **Transport recommendation:** `azure.identity.ManagedIdentityCredential` paired with a
  **tightly bounded explicit HTTPS transport** (gzip-encoded JSON array body, no HTTP
  redirects, exact destination origin pinning, single-record `<= 256 KiB` body, single
  retry budget) over `LogsIngestionClient` (which auto-chunks lists and stacks Azure Core
  retries unless constrained).

## 3. Managed Identity Backend & Environment Hardening (F02)

- **Approved initial environment:** Public Azure cloud and an approved Azure VM with
  **System-Assigned Managed Identity** (`principal_id` at DCR RBAC scope) only. No
  user-assigned identity selectors.
- **Controlled process environment (fail closed before credential construction):**
  Inspect `os.environ` and fail closed (`credential-acquisition-failed` / `validation-failed`)
  if any unsupported identity backend selector, endpoint override, or ambient proxy variable
  is set:
  - Identity/endpoint overrides checked by `azure-identity`'s `managed_identity.py`:
    `IDENTITY_ENDPOINT`, `IDENTITY_HEADER`, `IDENTITY_SERVER_THUMBPRINT`, `IMDS_ENDPOINT`,
    `MSI_ENDPOINT`, `MSI_SECRET`, `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_CLIENT_ID`,
    `AZURE_TENANT_ID`, `AZURE_AUTHORITY_HOST`, `AZURE_POD_IDENTITY_AUTHORITY_HOST`,
    `AZURE_TOKEN_CREDENTIALS`.
  - Proxy variables (uppercase and lowercase): `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
    `NO_PROXY`, `http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`.
- **SDK hygiene:** Use public `ManagedIdentityCredential()` API only (no undocumented
  private SDK kwargs as stable contracts); perform a version-specific `azure-identity`
  source & dependency review prior to implementation; never construct credential objects or
  call IMDS/network/DNS during dry run; never emit credential values or headers in diagnostics.
- **VM IMDS boundary:** A VM Managed Identity is shared by processes permitted to reach the
  IMDS endpoint (`169.254.169.254`), requiring a dedicated lab VM, controlled guest access,
  and DCR-only `Monitoring Metrics Publisher` (`3913510d-42f4-4e42-8a64-420c390055eb`) RBAC.

## 4. Separate Input Stream & Stored Table Schemas (F05)

- **Adapter HTTP request JSON array (1 item, 6 fields):**
  `SchemaVersion` (`int`), `OutputType` (`string`), `ExportId` (`string`), `ExportedAt`
  (`string`, preserved verbatim), `AlertCount` (`int`), `Groups` (`dynamic` JSON array).
- **DCR `streamDeclarations` (`Custom-SentinelLiteTelemetryV1`):** Declares those exact **6**
  typed columns (`SchemaVersion: int`, `OutputType: string`, `ExportId: string`,
  `ExportedAt: string`, `AlertCount: int`, `Groups: dynamic`).
- **Destination custom table (`SentinelLiteTelemetry_CL`):** Declares those **6** columns
  plus `TimeGenerated` (`dateTime`).
- **DCR `transformKql` (explicit typed projection; no redundant `todynamic`):**
  ```kusto
  source | project TimeGenerated = todatetime(ExportedAt), SchemaVersion = toint(SchemaVersion), OutputType = tostring(OutputType), ExportId = tostring(ExportId), ExportedAt = tostring(ExportedAt), AlertCount = toint(AlertCount), Groups = Groups
  ```
- **Local validity vs live submission freshness:** `parse_telemetry_json()` validates local
  structure regardless of age, whereas live `--send` rejects artifacts older than **24 hours**
  or > **5 minutes** in the future relative to UTC now (within Azure's 2-day past / 1-day
  future `TimeGenerated` window) without mutating `ExportId` or `ExportedAt`.

## 5. Immutable Payload Approval & Destination Binding (F04)

- **Strict versioned config:** Descriptor-hardened `0o700`/`0o600` read (`config_version == 1`,
  duplicate-key rejection, unknown-field rejection, exact types). Trusted local config and
  Azure admin integrity remain explicit assumptions (local pinning cannot detect admin-plane
  DCR routing drift).
- **Destination URL & parameter rules:** Public Azure endpoints only; exact trusted
  configured HTTPS origin matching verified suffix `*.ingest.monitor.azure.com` (ASCII
  hostname only, port `443` only, no userinfo, empty base path/query/fragment), validated
  `dcr_immutable_id` and `stream_name`, fixed `api-version=2023-01-01`, no caller-supplied
  URLs, redirects (`allow_redirects=False`), ambient proxies, or extra query params.
- **Immutable approval snapshot:** Before `--send` confirmation, build one immutable snapshot
  containing: (1) canonical uncompressed JSON request bytes (`<= 256 KiB`, `Groups <= 32 KiB`)
  plus gzipped wire bytes (`Content-Encoding: gzip`), (2) local SHA-256 of canonical request
  bytes (for operator confirmation only; never transmitted or derived from raw source reports),
  (3) exact HTTPS origin + full constructed upload URI, (4) `dcr_immutable_id`, `stream_name`,
  and expected `workspace_resource_id`, `output_stream`, `dcr_resource_id`, and
  `managed_identity_principal_id`.
- **Post-approval invariants:** Do **not** re-read or re-map source telemetry or config after
  approval; recheck live freshness and remaining deadline before each send; reject changed
  snapshots or expired approvals; reuse the exact approved bytes on every permitted retry.

## 6. Bounded Execution, Deadlines, & State Machine (F03)

- **45-second overall budget:** Starts **after** interactive operator confirmation and covers
  token acquisition, DNS, TCP connect (`5s` cap), TLS, HTTP send, response read (`15s` cap),
  retry sleeps, cleanup, and deadline expiration.
- **SDK retry limitation & isolation boundary:** Ordinary HTTP connect/read timeouts do not
  enforce a hard 45s wall-clock cap, especially because `ManagedIdentityCredential`'s
  `ImdsRetryPolicy` defaults to `retry_total=5` and `retry_backoff_max=60` (plus `2.5` for
  `410`). If a hard 45s wall-clock cap is required, future implementation must wrap token
  acquisition/upload in a cancellable isolated worker boundary (such as a short-lived child
  process terminated on deadline expiry, noting IPC/cleanup constraints).
- **Max 3 upload attempts:** Retry only definite pre-send transient failures and documented
  `429` throttling (`Retry-After` honored only when remaining budget allows).
- **Ambiguous outcomes:** Any `5xx` after send, partial write, post-send connection loss,
  timeout after send, or **unexpected status code** (including HTTP `200`, since only HTTP
  `204 No Content` is documented success) transitions immediately to
  `submission-outcome-unknown`. A later rejection never erases earlier uncertainty, and
  immediate KQL absence never proves non-ingestion.

### Explicit Submission State Machine

| State | Trigger / Condition | Next / Operator Action |
| --- | --- | --- |
| `validation-failed` | Artifact, config, freshness, or URL validation error. | Abort before any network/credential action. |
| `dry-run-completed` | Default command without `--send` (zero network/DNS/IMDS/creds). | Review summary, URI, and local SHA-256 snapshot. |
| `operator-declined` | Interactive `--send` confirmation refused or noninteractive `--send`. | Abort cleanly (`transmission-not-attempted`). |
| `credential-acquisition-failed` | Environment override/proxy rejected or `ManagedIdentityCredential` fails before HTTP send. | Abort without sending (`transmission-not-attempted`). |
| `transmission-not-attempted` | Pre-send DNS/connect failure after approval or deadline expired before send. | Safe to retry approved snapshot or abort. |
| `definite-submission-rejected` | Definite pre-accept `400`/`401`/`403`/`413` on attempt 1 (no prior ambiguous attempt). | Fix config/RBAC/artifact; never auto-regenerate `ExportId`. |
| `api-accepted` | Documented HTTP **`204 No Content`** received. | Proceed to later KQL verification (`query-visible-verified`). |
| `submission-outcome-unknown` | Post-send timeout, partial write, post-send drop, ambiguous `5xx`, or unexpected `200`/status. | **Halt retries**; verify by `ExportId` in KQL before any resend. |
| `query-visible-verified` | Out-of-band analyst KQL confirms `ExportId` presence & conflict-free status. | Record verification evidence. |
