---
title: 'TODO and FIXME Triage'
---

This page is a remediation register for the TODO and FIXME markers in the Prowler monorepo. Every entry carries a category, a one-line diagnosis, and a suggested action, so each marker is either resolved, converted into a tracked issue, or deliberately retired. Audit date: 15 December 2026.

## Summary

| Component | Code TODOs | Data-file placeholders | Total | Stale | Quick Win | Needs Issue | External | Test Debt |
|---|---|---|---|---|---|---|---|---|
| Prowler SDK (`prowler/`) | 98 | 113 | 211 | 4 | 20 | 167 | 19 | 1 |
| Prowler Cloud API (`api/`) | 44 | 0 | 44 | 17 | 2 | 21 | 0 | 4 |
| Prowler UI (`ui/`) | 7 | 0 | 7 | 1 | 0 | 2 | 1 | 3 |
| Prowler MCP (`mcp_server/`) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Total** | **149** | **113** | **262** | **22** | **22** | **190** | **20** | **8** |

Counts come from a case-sensitive search for TODO, FIXME and HACK. The 113 data-file placeholders are the `FamilyDescription: "TODO: Describe this control family"` strings in the three Cloud Controls Center (CCC) frameworks (`prowler/compliance/aws/ccc_aws.json`, `prowler/compliance/azure/ccc_azure.json`, `prowler/compliance/gcp/ccc_gcp.json`, roughly 37 each). Case-insensitive searches over-compare: compliance prose contains words such as "hacked", and Spanish framework text contains "todo", so those matches are excluded.

## Categories

| Category | Meaning | Typical verification |
|---|---|---|
| Stale | Superseded by a shipped change; the marker should be deleted. Includes time-boxed debt with a named removal trigger. | Confirm the superseding change, then remove the comment in a `chore:` commit |
| Quick Win | Small, local change with no design decision attached. | One small pull request, verified by existing tests |
| Needs Issue | A design decision is required first; the comment alone cannot be resolved safely. | Open a GitHub issue referencing file and line, then link it in the comment |
| External | Blocked on an upstream provider, API, or library limitation. | Track the upstream item (issue or changelog) in the comment |
| Test Debt | Missing or misplaced tests. | Add or move the test in a `test:` commit |

Deliberate versus accidental debt: deliberate debt carries a trigger ("drop after Neptune cutover", "once microsoft/kiota-python#515 is fixed") and stays until the trigger fires. Accidental debt has no trigger, no owner, and no deadline; those markers are the ones this register targets first.

## Prowler SDK

The plug-in architecture (external checks, providers and compliance frameworks shipped as wheels and discovered through entry points, per the Prowler Registry artifact model) superseded some older markers. Staleness was judged against that architecture: any TODO whose goal is now delivered by the `prowler.providers` entry-point contract or the shared provider validation library is stale.

### Pattern Groups (multiple occurrences)

| Pattern (locations) | Count | Category | Note | Suggested action |
|---|---|---|---|---|
| `prowler/providers/{aws,azure,gcp,kubernetes,m365,nhn}/*_provider.py` "this is not optional, enforce for all providers" (aws 110, azure 118, gcp 81, kubernetes 69, m365 115, nhn 51) | 6 | Needs Issue | Enforcement of `audit_metadata` and mutelist wiring belongs in the shared `Provider` contract, not per class | Raise one issue to move enforcement into `prowler/providers/common/provider.py`, then delete all six |
| `prowler/lib/check/check.py` 693, 698 "add more loggin here, we need the original exception" | 2 | Quick Win | Identical duplicated exception logging blocks | Log the original exception with `logger.exception`, delete both markers |
| `prowler/providers/aws/aws_provider.py` 509, 1055, 1985 "This can be moved to another class since it doesn't need self" | 3 | Quick Win | Static-method candidates left inline in a 2000-line provider class | Extract to a module-level helper, keep behavior identical |
| `prowler/lib/outputs/finding.py` 172, 181, 200, 201, 209, 211, 244 Azure and GCP metadata gaps (organization UID, authentication method, tenant IDs, subscription tags, subscription name and ID pairs) | 7 | External | Blocked on data the providers do not currently retrieve | Track per-provider enhancement issues; keep markers until the fetchers exist |
| `prowler/providers/m365/services/entra/entra_service.py` 260, 662, 700 "Remove this workaround once microsoft/kiota-python#515 is fixed" | 3 | External | Upstream Kiota generator defect workaround | Verify the upstream fix on the next dependency bump, then remove |
| `prowler/providers/{azure,m365}/*_provider.py` 540, 539 "setup_session or setup_credentials?" | 2 | Needs Issue | Naming and API-shape decision for the credentials setup method | Decide the canonical method name across providers, rename once |
| `prowler/providers/{azure,m365}/*_provider.py` 987, 1059 "fill this object with real values not default and set to none" | 2 | Quick Win | Placeholder identity objects returned to callers | Populate real identity values or return `None` deliberately |
| `prowler/providers/{kubernetes,github}/models.py` 31, 32 "move the below if to ProviderOutputOptions" | 2 | Needs Issue | Provider-specific output-option logic leaking into provider models | Fold the branch into `ProviderOutputOptions` in `prowler/providers/common/models.py` |
| Mutelist "Study regions in X": `prowler/providers/mongodbatlas/lib/mutelist/mutelist.py` 27, `prowler/providers/github/lib/mutelist/mutelist.py` 15 | 2 | External | Region dimension does not map to these providers | Decide and document region semantics for non-regional providers |
| `prowler/lib/outputs/compliance/{mitre_attack,cis}/models.py` 97, 324 "Create a parent class for the common fields" | 2 | Needs Issue | Per-provider compliance model classes duplicate shared fields | Introduce a shared base class per format in a refactor issue |
| `prowler/providers/aws/lib/service/service.py` 6, 64 "review the following code", 49 "remove this" | 3 | Needs Issue | Session and client bootstrap code flagged for review | Review in the provider-consolidation effort, then delete |
| `prowler/providers/aws/aws_provider.py` 2036, 2061 "this duplicates the provider arguments validation library" | 2 | Stale | A shared provider arguments validation library now exists | Delete the duplicated validation and call the shared library |
| `prowler/config/config.yaml` 66, 585 "create common config" | 2 | Needs Issue | Per-provider config blocks repeat common keys | Design a shared config section, then deduplicate |

### Individual Markers

| Location | Category | Note | Suggested action |
|---|---|---|---|
| `prowler/lib/cli/parser.py` 32 | Stale | "First step to support the new external provider implementation"; external providers now load through the `prowler.providers` entry point | Verify parser parity for external providers, then remove |
| `prowler/providers/common/provider.py` 19 | Stale | Reflection-based enforcement of Provider subclassing; the plug-in contract already requires it | Delete after confirming external-provider contract tests cover it |
| `prowler/__main__.py` 629 | Needs Issue | Checks produce Check_Report_XXX, outputs consume Finding; conversion lives in the entry point | Design a single finding-conversion seam |
| `prowler/__main__.py` 644 | Needs Issue | Hardcoded value should live in a config file | Move to `prowler/config/config.yaml` |
| `prowler/config/config.py` 256 | Quick Win | Default mutelist missing for Kubernetes, Azure, GCP | Ship the three default mutelist files |
| `prowler/lib/check/check.py` 81 | Needs Issue | AWS-specific code inside the generic check engine | Move into the AWS provider |
| `prowler/lib/check/check.py` 535 | Needs Issue | Same pattern: logic that belongs in the provider class | Move into the provider |
| `prowler/lib/check/models.py` 251 | Quick Win | `noqa` suppression for vulture false positives | Fix the naming that trips vulture, drop the `noqa` |
| `prowler/lib/check/models.py` 939 | Needs Issue | Rename class to CheckReportKubernetes | Rename with a deprecation window; touches Kubernetes checks and tests |
| `prowler/lib/check/compliance_models.py` 382 | Needs Issue | Compliance loading code parked in the check module | Move to a `prowler/compliance` support module |
| `prowler/lib/cli/parser.py` 392 | Quick Win | Argument choices not yet validated | Add `choices` validation |
| `prowler/lib/scan/scan.py` 40 | Needs Issue | String-typed check set should be a set of Check objects | Type the scanner input properly |
| `prowler/lib/scan/scan.py` 338 | Needs Issue | Provider-class responsibility performed by the scanner | Move into the provider |
| `prowler/lib/outputs/finding.py` 120 | Needs Issue | `fill_common_finding_data` placement | Extract into the shared finding model layer |
| `prowler/lib/outputs/finding.py` 575 | Needs Issue | Inline block flagged for extraction | Extract to a function |
| `prowler/lib/outputs/finding.py` 576 | Needs Issue | Azure, GCP and Kubernetes findings without resource_name | Decide the canonical resource identity per provider |
| `prowler/lib/outputs/outputs.py` 74 | Needs Issue | Function signature should narrow to check_findings, output_options and provider.type | Refactor the outputs entry signature |
| `prowler/lib/outputs/slack/slack.py` 74 | Needs Issue | Slack notifications support only some providers | Extend provider coverage or document the limit |
| `prowler/lib/outputs/ocsf/ocsf.py` 136 | Needs Issue | Field should be emitted only with the Cloud profile | Gate the field on the profile flag |
| `prowler/lib/outputs/jira/jira.py` 812 | Needs Issue | Static credentials hook for future use | Decide whether this surface should exist at all |
| `prowler/lib/outputs/compliance/compliance_output.py` 112 | Needs Issue | Compliance output classes bypass the Output base class | Refactor to reuse Output init and properties |
| `prowler/lib/outputs/compliance/compliance_check.py` 5 | Needs Issue | Helper belongs in the Check class | Move it |
| `prowler/lib/outputs/common.py` 8 | Test Debt | Missing test for `outputs_unix_timestamp` | Add a unit test in `tests/lib/outputs/` |
| `prowler/providers/common/provider.py` 31 | Needs Issue | Enforce audit_metadata for all providers | Same issue as the six per-provider markers above |
| `prowler/providers/common/provider.py` 113 | Needs Issue | `test_connection` still not universal; enforcement commented out | Finish provider-by-provider adoption, then uncomment |
| `prowler/providers/common/provider.py` 123 | Needs Issue | Arguments validation timing (parse time versus provider build time) | Decide and document the validation point |
| `prowler/providers/common/provider.py` 132 | Needs Issue | AWS-only logic in the common provider | Generalize or specialize explicitly |
| `prowler/providers/common/models.py` 11 | Needs Issue | Audit_Metadata not used by all providers | Adopt across providers with the enforcement issue |
| `prowler/providers/common/models.py` 44 | Quick Win | Shodan API key injection logic flagged for revisit | Simplify the config-update branch |
| `prowler/providers/aws/aws_provider.py` 242 | Needs Issue | Uncertain reuse of AwsSetUpSession | Decide session construction path |
| `prowler/providers/aws/aws_provider.py` 709 | Quick Win | Values not passed from the input | Wire the input values |
| `prowler/providers/aws/aws_provider.py` 711 | Quick Win | MFA ARN not validated here | Add validation |
| `prowler/providers/aws/aws_provider.py` 814 | Quick Win | Session refresh could use botocore DeferredRefreshableCredentials | Spike, then adopt if it removes the workaround |
| `prowler/providers/aws/aws_provider.py` 988 | Needs Issue | Value should be retrieved automatically | Determine the source and automate |
| `prowler/providers/aws/aws_provider.py` 1039 | Quick Win | Long function should be split | Split without behavior change |
| `prowler/providers/aws/aws_provider.py` 1327 | Needs Issue | Function flagged for review | Review during provider consolidation |
| `prowler/providers/aws/aws_provider.py` 1339 | Needs Issue | `self._audit_resources` should be a `list[ARN]` instead of `list[str]` | Type the audit resources |
| `prowler/providers/aws/lib/arguments/arguments.py` 29 | Quick Win | Pending ARN validation | Add validation |
| `prowler/providers/aws/lib/arguments/arguments.py` 50 | Quick Win | Pending session duration validation | Add validation |
| `prowler/providers/aws/lib/arn/arn.py` 23 | Needs Issue | ARN parser re-instantiates instead of parsing | Refactor to a pure parse function |
| `prowler/providers/aws/lib/resource_api_tagging/resource_api_tagging.py` 6 | Needs Issue | Ownership unclear: provider library or provider | Decide ownership, move or delete |
| `prowler/providers/aws/lib/s3/s3.py` 181 | Needs Issue | Logic differs on Microsoft Windows | Reproduce, then fix or document |
| `prowler/providers/aws/lib/s3/s3.py` 222 | Needs Issue | Download path needs optimization if called per-process | Profile, then optimize |
| `prowler/providers/aws/lib/s3/s3.py` 290 | Quick Win | AWSProvider and SecurityHubProvider test_connection are near-duplicates | Extract the shared connection test |
| `prowler/providers/aws/lib/quick_inventory/quick_inventory.py` 320 | Quick Win | FIXME: should call `S3.get_object_path` | Switch to the S3 class method |
| `prowler/providers/aws/services/accessanalyzer/accessanalyzer_service.py` 89 | External | ListFindingsV2 integration pending | Track the API availability, then integrate |
| `prowler/providers/aws/services/s3/s3_service.py` 65 | External | FIXME: CloudTrail bucket audited in another region | Handle cross-region CloudTrail buckets explicitly |
| `prowler/providers/aws/services/iam/lib/policy.py` 487 | Needs Issue | Deny statements lack evaluation logic | Design deny-statement handling |
| `prowler/providers/azure/azure_provider.py` 303 | Needs Issue | Placement question: provider or identity object | Decide ownership |
| `prowler/providers/azure/azure_provider.py` 378 | Needs Issue | Enforcement should live in argparse or the provider | Pick one enforcement point |
| `prowler/providers/azure/services/keyvault/keyvault_service.py` 20 | Needs Issue | Credentials assignment flagged for review | Review credential reuse |
| `prowler/providers/azure/services/keyvault/keyvault_service.py` 229 | Needs Issue | Catch-all HTTP error handling | Narrow the exception handling |
| `prowler/providers/azure/azure_provider.py` 1084 | External | Tags and labels not retrieved | Requires provider data fetch work |
| `prowler/providers/azure/azure_provider.py` 1085 | External | AzureSubscription not filled | Requires subscription fetch work |
| `prowler/providers/gcp/gcp_provider.py` 280 | Needs Issue | Mutelist or config logic pending move for AWS, GCP, Azure and Kubernetes | Batch with the provider-enforcement issue |
| `prowler/providers/gcp/gcp_provider.py` 600 | Quick Win | Beautify audited profile output, default to "default" | Small formatting fix |
| `prowler/providers/gcp/gcp_provider.py` 601 | Quick Win | `print_credentials` should show name, number, organization | Extend the print payload |
| `prowler/providers/gcp/gcp_provider.py` 856 | External | Call requires permissions the scanner may not hold | Document required IAM permissions |
| `prowler/providers/gcp/models.py` 16 | External | Resource name needs another API | Track the fetcher enhancement |
| `prowler/providers/m365/m365_provider.py` 118 | Quick Win | Deprecated user and password parameters pending removal | Remove in the next minor with a changelog entry |
| `prowler/providers/m365/m365_provider.py` 1059 | Quick Win | Same placeholder identity object as Azure 987 | Grouped above |
| `prowler/providers/nhn/nhn_provider.py` 51 | Needs Issue | Part of the enforce-for-all-providers group | Grouped above |
| `prowler/providers/nhn/lib/service/service.py` 1 | Needs Issue | Common service methods missing as the provider grows | Extract shared helpers at the next service addition |
| `prowler/lib/outputs/compliance/cis/models.py` 29 | External | Field optional because absent from CIS 1.5, 2.0 and 3.0 AWS benchmarks | Resolve when benchmark content provides the field |
| `prowler/compliance/{aws,azure,gcp}/ccc_{aws,azure,gcp}.json` | Needs Issue | 111 `FamilyDescription: "TODO: Describe this control family"` placeholders, roughly 37 per CCC framework | Author the family descriptions; every entry exists and is machine-checkable |

## Prowler Cloud API

### Top Items

| Location | Category | Note | Suggested action |
|---|---|---|---|
| 17 markers: "drop after Neptune cutover" and "drop the is_migrated argument after Neptune cutover" in `api/src/backend/api/models.py` 880, `config/django/production.py` 52, `api/attack_paths/views_helpers.py` 116, 134, 187, `api/attack_paths/queries/aws_deprecated.py` 1, `api/attack_paths/queries/registry.py` 3, 19, 44, 57, `api/attack_paths/sink/factory.py` 121, `api/v1/views.py` 3233, 3270, `tasks/jobs/attack_paths/db_utils.py` 210, 262, `api/tests/test_views.py` 6468, 6635 | Stale | Deliberate, time-boxed debt with a clear removal trigger (the Neptune database cutover) | On cutover completion, run a single `chore:` sweep deleting all 17 and the `is_migrated` parameter |
| `api/src/backend/api/v1/views.py` 4793 | Quick Win | Default role name should move to a constant or enum | Extract to a constants module |
| `api/src/backend/api/v1/serializers.py` 298 | Quick Win | Parent class may switch to `TokenRefreshSerializer` from simplejwt | Compare behavior, switch if compatible |
| `api/src/backend/api/v1/serializers.py` 1278, 1311 | Needs Issue | Mutelist fields omitted "when implemented" | Decide the mutelist surface for scans, then add |
| `api/src/backend/api/v1/views.py` 757, `config/settings/social_login.py` 38, 73 | Needs Issue | SAML certificate validation unimplemented (3 markers) | Design certificate validation before enabling SAML for production tenants |
| `api/src/backend/api/v1/views.py` 2740, 2786 | Needs Issue | Compliance framework unsupported for provider: detailed responses missing | Add provider-aware error payloads |
| `api/src/backend/api/v1/views.py` 6838 | Needs Issue | Field semantics pending Schedule implementation | Resolve with the scheduling design |
| `api/src/backend/api/v1/views.py` 8783 | Needs Issue | Ephemeral resources strategy will remove a hot path | Track with the resources architecture work |
| `api/src/backend/api/base_views.py` 189 | Needs Issue | View refactor pending RLS improvements on users | Batch with RLS hardening |
| `api/src/backend/config/django/production.py` 12 | Needs Issue | Multi-database routing for Django | Evaluate routers when read replicas arrive |
| `api/src/backend/tasks/tasks.py` 1028 | Needs Issue | Synchronous execution inside a task, flagged as not recommended | Move to an async pattern or a dedicated queue |
| `api/src/backend/tasks/tasks.py` 1036 | Needs Issue | Output-file cleanup periodic task missing | Add the periodic task |
| `api/src/backend/tasks/tasks.py` 1349 | Needs Issue | Integration types hardcoded in a dispatch | Extend the dispatch table per integration type |
| `api/src/backend/api/utils.py` 572, 785 | Needs Issue | Integration connection tests not unified (2 markers) | Design a common connection-test interface |
| `api/src/backend/api/v1/serializers.py` 3066 | Needs Issue | Duplicated serializer logic | DRY when the next variant appears |
| `api/src/backend/api/models.py` 786 | Needs Issue | New index may replace `scans_prov_state_ins_desc_idx` | Confirm usage, then drop the old index |
| `api/src/backend/api/models.py` 1210 | Needs Issue | Resource search feature stub | Scope and issue the search design |
| `api/src/backend/tasks/jobs/threatscore_utils.py` 39 | Needs Issue | Logic assumes 1:1 finding-resource relation | Revisit when the relation changes |
| `api/src/backend/tasks/jobs/scan.py` 1048 | Needs Issue | Workaround pending `finding.uid` text field migration | Run the migration, then remove |
| `api/src/backend/tasks/tests/test_tasks.py` 241, 885 | Test Debt | Test module holds code destined for outputs/reports jobs; periodic cleanup task untested | Move and add coverage |
| `api/src/backend/tasks/tests/test_scan.py` 1789 | Test Debt | Aggregation tests missing | Add aggregation coverage |
| `api/src/backend/api/tests/test_views.py` 12616 | Test Debt | Test may fail randomly because requirements are unordered | Make the fixture deterministic |

### Patterns

- The Neptune cutover cluster (17 markers) dominates: it is the largest deliberate-debt block in the repository and has an owner-shaped trigger, so it needs a calendar deadline attached rather than code work today.
- Integration surface debt concentrates in `tasks/tasks.py` and `api/utils.py`: per-type dispatch, untested cleanup tasks, and ununified connection tests.
- SAML and certificate validation appears three times across settings and views; it is a security-relevant design gap, not cleanup.

## Prowler UI

Seven real markers; seven additional grep matches are false positives from the `STEP_STATE.TODO` enum in `app/(prowler)/realtime/`.

| Location | Category | Note | Suggested action |
|---|---|---|---|
| `ui/app/(prowler)/providers/providers-page.utils.ts` 589 | Needs Issue | Page computes data a dedicated lightweight endpoint should serve | Design the endpoint with the API team |
| `ui/types/env.d.ts` 72 | Stale | Reserved runtime config registered with no UI consumer | Delete the registration unless a consumer lands |
| `ui/lib/compliance/asd-essential-eight.tsx` 24 | Needs Issue | `_filter` reserved for a future Maturity Level, tracked as PROWLER-1470 | Keep the ticket link, resolve with the ticket |
| `ui/app/(prowler)/realtime/...` none | External | `ui/components/scans/table/scan-jobs-row-actions.tsx` 250: Cancel Scan awaits a public backend scan-cancellation endpoint | Blocked on the API; keep the component behind the comment |
| `ui/components/filters/filter-summary-strip.test.tsx` 46 | Test Debt | Full filter strip flow deferred to Playwright E2E | Write the E2E spec |
| `ui/components/filters/apply-filters-button.test.tsx` 48 | Test Debt | Full apply-filters flow deferred to Playwright E2E | Write the E2E spec |
| `ui/components/shadcn/table/data-table-filter-custom-batch.test.tsx` 168 | Test Debt | Batch-mode integration tests deferred to Playwright E2E | Write the E2E spec |

## API Monolith Split Proposal

This section is a proposal, not an implementation plan in progress. Current sizes: `api/src/backend/api/models.py` 3204 lines with 33 models, `api/src/backend/api/filters.py` 1914 lines with 48 FilterSets, `api/src/backend/conftest.py` 2647 lines with dozens of RBAC fixtures.

### Bounded Contexts

| Context | Models (current line ranges in `api/src/backend/api/models.py`) | Notes |
|---|---|---|
| Identity and Tenancy | User (145), Membership (185), TenantAPIKey (224), Invitation (1412), Role (1475), RoleProviderGroupRelationship (1547), UserRoleRelationship (1571), InvitationRoleRelationship (1595), SAMLToken (2090), SAMLDomainIndex (2110), SAMLConfiguration (2144) | Owns RLS user resolution, RBAC joins, SAML |
| Providers and Integrations | Provider (279), ProviderGroup (536), ProviderGroupMembership (563), ProviderSecret (1357), Integration (2014), IntegrationProviderRelationship (2069) | Integration could split out later if it grows |
| Scans and Tasks | Task (587), Scan (678 with ScanQuerySet 621), AttackPathsScan (823) | AttackPathsScan pairs with the `attack_paths` subpackage |
| Findings and Resources | Resource (952), ResourceTag (919), ResourceTagMapping (1083), Finding (1118), ResourceFindingMapping (1302) | Partitioned models; highest write volume |
| Compliance and Summaries | ComplianceOverview (1619), ComplianceRequirementOverview (1663), ComplianceOverviewSummary (1718), ScanSummary (1772), DailySeveritySummary (1833), FindingGroupDailySummary (1892), ResourceScanSummary (2375), ScanCategorySummary (2424), ScanGroupSummary (2482), ThreatScoreSnapshot (2927), AttackSurfaceOverview (3058), ProviderComplianceScore (3118), TenantComplianceSummary (3171) | All read-optimized summary tables |
| Muting | MuteRule (2649) | Tiny, leaf dependency |
| Lighthouse | LighthouseConfiguration (2543), Processor (2702), LighthouseProviderConfiguration (2741), LighthouseTenantConfiguration (2834), LighthouseProviderModels (2876) | Recent feature, few inbound foreign keys |

### Phased Migration Sketch

Phase 0 - Preparation: introduce `api/src/backend/api/domains/` packages that re-export the same models, pin `db_table` values so table names never change, and keep `api/models.py` importing from the domains so existing imports stay valid. No database migrations are required because table names are pinned.

Phase 1 - Leaf domains: extract Muting, Lighthouse, and the SAML trio from Identity. These have the fewest inbound dependencies and prove the import-shim pattern. Split their FilterSets (`MuteRuleFilter`, `LighthouseProviderConfigFilter`, `LighthouseProviderModelsFilter`) into per-domain filter modules.

Phase 2 - Identity and Tenancy: move the RBAC cluster. Highest fixture coupling: `conftest.py` should split in the same phase into per-domain fixture plugins (`fixtures/identity.py`, `fixtures/rbac.py`, `fixtures/scans.py`) registered through `pytest_plugins`, because every test touches identity fixtures.

Phase 3 - Findings and Resources: partitioned models (`Finding`, `ResourceFindingMapping`) require verifying that partition management is name-based, not app-label-based, before the move.

Phase 4 - Scans, Tasks, Summaries, Compliance: the most cross-referenced cluster; move last, after the others stabilize.

Phase 5 - Attack Paths: promote the existing `api/attack_paths/` subpackage (queries, sink, helpers) to a full domain app, deleting `aws_deprecated.py` in the same change as the Neptune cutover sweep.

Constraints to respect throughout: `RowLevelSecurityProtectedModel` and the partition managers must stay importable from one place; Django JSON:API resource names must remain stable for the UI; `docs/` and OpenAPI references regenerate after the split. Each phase is independently shippable and revertible; no phase changes runtime behavior.
