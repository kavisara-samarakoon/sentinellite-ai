# SentinelLite Azure Ingestion Companion

This separate development package previews one saved SentinelLite telemetry export.
The preview validates inputs, destination, wire mapping and compression locally.
Explicitly approved sending uses Azure VM system-assigned Managed Identity. The FU01
implementation was independently reviewed. FU02 validation uses local wheels and mocked
transports. Independent FU02 acceptance, merge, release, deployment, remote Ubuntu CI,
live Azure and actual KQL execution remain pending. The core package has no Azure dependency.

## Install from verified local development wheels

Use a clean Python 3.11 or 3.14 virtual environment with local dependencies. The
development core and companion wheels come from the candidate checkout. Verify their
SHA-256 digests against its evidence before installation. The historical published
`v1.3.0-beta` wheel shares the development core's version and predates the telemetry
interface.

```bash
python -m pip install --no-index --find-links /path/to/wheelhouse --require-hashes -r /path/to/interpreter.lock
python -m pip install --no-index --no-deps /path/to/verified/development/sentinellite_ai-1.3.0b0-py3-none-any.whl /path/to/verified/adapter/sentinellite_azure_ingestion-0.1.0.dev0-py3-none-any.whl
python -m pip check
sentinellite-azure --help
```

The provisional core version requirement describes the development build interface.
Public dependency selection and publication are deferred. The review evidence records
the exact wheel digests, build tools and installed module origins for this batch.
The reviewed send dependency set uses Azure Identity 1.27.0, Azure Core 1.41.0 and MSAL
1.39.0. Use the matching macOS ARM64 wheelhouse and lock for Python 3.11 or 3.14
for the offline matrix. Ubuntu CI resolves its own transitive dependencies and records
the installed selections.

## Preview an export

Use the synthetic JSON example in the
[Azure infrastructure handoff](../../docs/cloud/azure-ingestion-infrastructure-handoff.md#2-non-secret-handoff-configuration-example-design-placeholder-only)
as the configuration shape. It requires integer `config_version` 1 and the exact
`azure` object shown there. The endpoint must be the exact operator-approved public Azure
HTTPS origin. The adapter enforces that origin, the DCR immutable ID, stream and API
version in the upload URI. The DCR resource ID, workspace, output table and expected
principal are immutable handoff metadata. Verify the effective principal, workspace and
table routing through Azure infrastructure and RBAC before an authorized run.

```bash
sentinellite-azure upload /path/to/private/telemetry.json --config /path/to/private/azure.json
```

Place each file in an owner-owned directory with mode `0700`. Each file must be
owner-owned and have no group or other permission bits, for example mode `0600`.
The companion uses the core's descriptor-based reader and checks both metadata and read
bounds. No permission or source-file changes are made. The security model assumes
trusted ancestors, ACLs and filesystems, and a trusted same-UID execution environment.
No-follow protection applies to the opened final parent and file components. Metadata
checks cannot guarantee exclusive access against equivalent-privilege processes.

Telemetry is limited to 64 KiB and a JSON depth of 64. Configuration is limited to
16 KiB and a JSON depth of 8. The wire payload is one JSON array with one six-field
record, encoded as UTF-8 with sorted keys, compact comma/colon separators and finite
numbers. The DCR derives `TimeGenerated`. The preview caps the canonical body and gzip
body at 256 KiB each and the canonical `Groups` field at 32 KiB. Gzip uses an empty
filename and zero modification time. One strictly bounded decompression check verifies
the exact canonical bytes. Gzip is companion policy. Azure supports it as an option.

The preview prints the exact URI, expected routing metadata, export identity, byte
counts, local canonical SHA-256 and freshness. Keep this operational metadata private.
It omits the request body and source paths. The default preview runs without credentials,
network access or the Azure SDK. Stale exports can be previewed.

## Approval and submission behavior

In a separately authorized Azure VM run, `--send` requires a terminal and the exact
confirmation `SEND`. Live eligibility includes ages up to 24 hours and future skew up to
five minutes. The immutable snapshot carries the exact origin, route and metadata, the
export ID and timestamp, and both wire representations. The CLI, supervisor and worker
recheck the binding without rereading either input. The local checksum detects accidental
changes within this trusted process boundary. Authorization comes from operator confirmation.

The child starts with an empty environment. The supervisor rejects ambient identity,
proxy and trust overrides. The pinned SDK uses the restricted system-assigned IMDS transport
and a fixed Azure Monitor audience. The stdlib `http.client.HTTPSConnection` uses verified
TLS and a single POST per attempt with no redirect handling or response-body logging.
DCR authorization and the VM identity
are controlled by Azure infrastructure. Other permitted guest processes can use that VM
identity, and local validation cannot detect administrator changes to DCR routing.

The 45-second deadline starts at confirmation. The supervisor reserves the last half
second for termination and reaping, and the child watchdog exits upon deadline or parent loss
when the OS can schedule it. The bounded pipe protocol uses bytes and fixed result frames.
It conveys no token. The supervisor records possible transmission before issuing permission.
Termination and reaping interrupts preserve the classified result while cleanup makes bounded
escalation and reaping attempts. Repeated interrupts, uninterruptible kernel operations or
scheduling stalls can prevent cleanup or interrupt result delivery outside cleanup.
Terminating a worker cannot determine whether Azure received its request.

After each HTTPS connection, the worker rechecks UTC freshness and its absolute monotonic
deadline before starting the POST. It limits the socket I/O timeout to the lesser of
15 seconds and the remaining worker budget. A failed gate closes the connection and
preserves any prior definite rejection.

There are at most three attempts. Only definite transient pre-send failures and HTTP 429
are retried. `Retry-After` is capped at 30 seconds and must fit the remaining budget.
HTTP 400, 401, 403 and 413 are definite rejections even after a permitted retry. A terminal
429 is also a definite rejection. An ambiguous failure halts further submission. HTTP 204
confirms API acceptance only. Ingestion, indexing and query visibility require separate
verification. Immediate KQL absence is inconclusive.

| Exit | Result |
| --- | --- |
| 0 | `dry-run-completed`, `api-accepted` or CLI help |
| 2 | `validation-failed` for arguments, input, dependency, snapshot or live freshness |
| 3 | `operator-declined` for rejected or noninteractive confirmation |
| 4 | `transmission-not-attempted` when failure is known to precede sending |
| 5 | `credential-acquisition-failed` for rejected ambient settings, SDK or identity failures |
| 6 | `definite-submission-rejected` for a definitive HTTP rejection |
| 7 | `submission-outcome-unknown` when acceptance cannot be ruled out |

For a private-input error, verify the final parent and file type, owner, permissions and
size. For a development core error, verify the source and digest of the installed core
wheel. For an identity failure, check the pinned dependencies, unsupported environment
settings, approved VM identity and DCR-scoped role through the authorized infrastructure
workflow. Preserve the approved export ID when investigating an unknown outcome.
