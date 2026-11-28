# SentinelLite AI — ARM-SecNet Infrastructure Handoff Contract (SENT-C3)

ARM-SecNet owns all Azure provisioning and Terraform. SentinelLite AI owns local offline
telemetry export and future companion adapter validation. Do **not** assume ARM-C0 or ARM-C1
has completed without recorded evidence; SENT-C1 and Issue #17 remain separate pending work.

## 1. Required Azure Resources & Pre-Deployment Verification

| Component | Required Type & Management API Version | Pre-Deployment & Verification Requirements |
| --- | --- | --- |
| Azure VM | Ubuntu LTS (`x86_64` or approved arch) | System-Assigned Managed Identity enabled; dedicated lab workload; controlled guest access; approved outbound HTTPS (`443`) egress and local IMDS access only. |
| Log Analytics Workspace | `Microsoft.OperationalInsights/workspaces` | Approved region & subscription eligibility; consistent region with DCR; configured daily cap + budget alert; approved retention (e.g., 30–31 days). |
| Custom Table | `Microsoft.OperationalInsights/workspaces/tables@2022-10-01` | Name `SentinelLiteTelemetry_CL`; verified `plan: "Analytics"`; 7 columns: `TimeGenerated` (`dateTime`), `SchemaVersion` (`int`), `OutputType` (`string`), `ExportId` (`string`), `ExportedAt` (`string`), `AlertCount` (`int`), `Groups` (`dynamic`). |
| Data Collection Rule | `Microsoft.Insights/dataCollectionRules@2023-03-11` | `kind: "Direct"` (DCE only if Private Link / AMPLS requires it); 6-column `streamDeclarations` `Custom-SentinelLiteTelemetryV1`; explicit `transformKql` deriving `TimeGenerated = todatetime(ExportedAt)` with `Groups = Groups` (no `todynamic`) to `Custom-SentinelLiteTelemetry_CL`. |
| RBAC Assignment | `Microsoft.Authorization/roleAssignments` | Direct assignment of `Monitoring Metrics Publisher` (`3913510d-42f4-4e42-8a64-420c390055eb`) to VM `principal_id` at **DCR scope only**; no fallback to wider roles; **verify** propagation rather than assuming a fixed timer. |
| Query Access | Separate analyst/operator principal | Least-privilege Log Analytics Reader / query access assigned separately from the VM uploader identity. |

## 2. Non-Secret Handoff Configuration Example (Design Placeholder Only)

```json
{
  "config_version": 1,
  "azure": {
    "dcr_resource_id": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-armsecnet-lab/providers/Microsoft.Insights/dataCollectionRules/dcr-sentinellite-telemetry",
    "dcr_immutable_id": "dcr-00000000000000000000000000000000",
    "ingestion_endpoint": "https://dcr-example-0000.eastus-1.ingest.monitor.azure.com",
    "workspace_resource_id": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-armsecnet-lab/providers/Microsoft.OperationalInsights/workspaces/law-armsecnet-lab",
    "stream_name": "Custom-SentinelLiteTelemetryV1",
    "output_stream": "Custom-SentinelLiteTelemetry_CL",
    "managed_identity_principal_id": "11111111-1111-1111-1111-111111111111",
    "auth_mode": "system_assigned_managed_identity"
  }
}
```

## 3. Illustrative Volume, Symbolic Cost Model, & Teardown

- **Hypothetical volume estimate (not measured billable ingestion or an approved upload count):**
  `100` synthetic exports at an assumed `10 KiB` per record with at most `3` potentially
  stored retry attempts each yields `100 * 10 KiB * 3 = 3,000 KiB` (`~2.93 MiB`,
  `~0.00286 GiB`) of hypothetical raw request/stored volume. Wire bytes differ from billed
  workspace ingestion bytes; actual billed volume must be verified later via `_BilledSize`
  and `_IsBillable`.
- **Symbolic monetary cost model:**
  `TotalCost = (BilledIngestionGB * RegionalAnalyticsRatePerGB) + RetentionBeyond31DaysCost + VMDiskNetworkPublicIPCost + OptionalPrivateLinkCost + OptionalAlertingCost`
- **Cost & safeguard rules:** Verify regional Azure pricing and subscription eligibility
  before deployment (never assume free allowances, student credits, or trial entitlements).
  Obtain owner cost approval and restrict live tests to synthetic-only payloads. Budget alerts
  and daily caps are safeguards, not guaranteed hard spending limits.
- **Teardown sequence & propagation caveats (ARM-SecNet):**
  1. Stop all `sentinellite-azure` runs.
  2. Remove DCR `Monitoring Metrics Publisher` role assignment (note RBAC revocation can lag
     across cached tokens/authorization planes).
  3. Delete or disable the dedicated DCR (and DCE if provisioned).
  4. Apply approved workspace/table retention or purge/deletion procedures (deleting a custom
     table does not immediately purge all retained data or stop all charges).
  5. Destroy dedicated VM/network/storage/workspace resources via ARM-SecNet Terraform (note
     resource deletion propagation delays).
  6. Capture teardown evidence confirming zero residual resources and final billing status.
