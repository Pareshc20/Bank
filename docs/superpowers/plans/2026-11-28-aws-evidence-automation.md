# AWS Evidence Automation Implementation Plan (Plan 2 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the Plan 1 knowledge pack into working evidence collection for AWS. That means read-only Cloud Custodian checks and native collectors running inside the bank's AWS Organization, a tamper-evident evidence store, manual-evidence import, a gap report, an RBI evidence-pack index, redacted exports, a generic GRC export, CloudFormation deployment and signed release packages.

**Architecture:** Every check, collector and manual upload produces the same `EvidenceRecord`, written to an `EvidenceStore`: a local directory for tests and dev, or an S3 bucket with Object Lock inside the bank's compliance account. Per-cloud mapping files tie master control IDs to Custodian policies and collectors. A status aggregator turns records plus the scoped control set (Plan 1 resolver) into per-control status, which feeds the workbook, gap report, evidence index and GRC export. Every output can be generated in a redacted form.

**Tech Stack:** Python ≥3.11, existing `bccm` package, c7n (Cloud Custodian) 0.9.53, boto3, moto 5.x (tests only, server mode), cfn-lint (tests only), cryptography (Ed25519 signing), openpyxl. All Apache-2.0 / MIT / BSD / MIT-0.

**Spec:** `docs/superpowers/specs/2026-11-22-bank-cloud-compliance-module-design.md` (§3, §4, §8.2–8.5, §11; decisions D3, D5, D6, D7, D9)

**Builds on:** Plan 1 (`docs/superpowers/plans/2026-11-22-knowledge-pack-core.md`). Existing interfaces used here: `load_repo`, `load_profile`, `validate_repo`, `resolve(repo, profile) -> ScopedControlSet`, `ScopedControl(control, clauses, effective_from, has_unverified)`, `write_workbook(scoped, repo, out)`, `cli._load_valid_repo`, `cli._scoped`, `outputs.common.split_text`, `outputs.common.regulation_for`.

## Global Constraints

- **Strictly read-only in bank accounts.**
  - Custodian policies have **no `actions`** and no `mode` other than `pull`.
  - The runner always passes `--dryrun`.
  - The member-account role grants only read actions and explicitly denies data-plane reads.
  - `bccm validate` enforces the first point (Task 3).
- **Indian regions:** `ap-south-1` (Mumbai) and `ap-south-2` (Hyderabad). The deployment template refuses any other region.
- **Raw evidence never leaves the tenancy.** Outputs written with `--redacted` contain no AWS account ID (`\b\d{12}\b`), no ARN (`arn:aws[\w-]*:`), no `s3://` URI, no raw artefact path, and no AWS resource ID matching `\b(i|vol|snap|sg|subnet|vpc|eni|ami|rtb|igw|nat|db|cluster|fs|key)-[0-9a-f]{8,17}\b`.
- **Redaction tokens:** `acct-` + the first 10 hex characters of HMAC-SHA256(key, value) for accounts, and `res-` + the same for anything else. The key comes from env `BCCM_REDACTION_KEY` (hex, ≥32 bytes). Redacted generation without the key exits 1.
- **Evidence records** follow spec §8.2 plus the fields added below. Every automated `pass` or `fail` has `raw_artefact_uri` and `raw_artefact_sha256`.
- **Native findings:** a native finding is a `pass` only if the raw finding **and** a resource configuration snapshot (AWS Config configuration item) are stored and hashed. Otherwise it is `supporting` (spec §8.3).
- **Wording:** outputs never contain "is compliant" or "ensures compliance". Status words are exactly: `pass`, `fail`, `error`, `attested`, `incomplete`, `stale`, `not_assessed`.
- **Tests are offline.** No real AWS calls. `tests/conftest.py` sets fake credentials (`AWS_ACCESS_KEY_ID=testing`, etc.) and `AWS_DEFAULT_REGION=ap-south-1`.
- **Dependencies are permissive only.** Terraform is **not** used (BUSL licence). AWS IaC is CloudFormation.
- **Dates and times:** `checked_at` is stored as UTC ISO-8601 with `Z`. The IST rendering (`+05:30`) appears in outputs only.
- `__version__` becomes `0.2.0` in Task 12.

## Review Focus

1. **An account or region with no resources of a checked type.** Expect a `pass` record for each (policy, account, region), so the control is assessed rather than `not_assessed`. Test: Task 4 (`test_empty_result_writes_pass_record`).
2. **Custodian fails in one region** (AccessDenied, region not opted in). Expect `error` records for that policy and region, collection carries on for the rest, and the control never shows `pass`. Test: Task 4 (`test_region_failure_records_error_and_continues`), Task 7 (`test_error_beats_pass`).
3. **An ARN or account ID inside free text** (a finding title, a manifest note, an attester field). Expect it masked in every redacted output. Test: Task 8 (`test_ids_inside_free_text_are_masked`).
4. **A manifest row that is bad** (control not in scope, file missing, unknown attester date). Expect the whole import to be rejected with row numbers and nothing written. Test: Task 6 (`test_bad_row_rejects_whole_import`).
5. **Collection re-run on the same day.** Expect the newest run for each check key to win, so an older `fail` never overrides a newer `pass` and vice versa. Test: Task 7 (`test_latest_run_wins`).

---

## File Structure

```
schemas/evidence.schema.json            # Task 1
schemas/mapping.schema.json             # Task 2
mappings/aws/<control-id>.yaml          # Task 2 (one file per AWS-mapped control)
checks/custodian/aws/<control-id>.yml   # Tasks 3a/3b
src/bccm/evidence/__init__.py
src/bccm/evidence/model.py              # EvidenceRecord, RunMeta (Task 1)
src/bccm/evidence/store.py              # EvidenceStore, LocalStore, S3Store, open_store (Task 1)
src/bccm/mappings.py                    # load/validate mappings (Task 2)
src/bccm/aws/__init__.py
src/bccm/aws/custodian_runner.py        # Task 4
src/bccm/aws/collectors.py              # Task 5
src/bccm/aws/collect.py                 # orchestration (Task 5)
src/bccm/evidence/manual.py             # Task 6
src/bccm/status.py                      # aggregation (Task 7)
src/bccm/outputs/gap_report.py          # Task 7
src/bccm/outputs/evidence_index.py      # Task 7
src/bccm/outputs/redact.py              # Task 8
src/bccm/outputs/grc_export.py          # Task 8
deploy/aws/compliance-account.yaml      # Task 9
deploy/aws/member-readonly-role.yaml    # Task 9
deploy/aws/baseline-optional/*.yaml     # Task 9
Dockerfile                              # Task 9
src/bccm/release.py                     # Task 10
tests/conftest.py, tests/aws/…          # moto fixtures
```

---

### Task 1: Evidence record and evidence store

**Files:** Create `schemas/evidence.schema.json`, `src/bccm/evidence/{__init__,model,store}.py`, `tests/conftest.py`, `tests/test_evidence_store.py`. Modify `pyproject.toml`: add deps `boto3>=1.34` and `c7n==0.9.53`; add dev deps `moto[server]>=5.0` and `cfn-lint>=1.0`.

**Interfaces:**
- Produces:
  - `EvidenceRecord` (frozen dataclass), with these fields:
    - `control_id: str`
    - `cloud: str`
    - `account: str | None`
    - `region: str | None`
    - `resource_id: str | None`
    - `result: str` (enum below)
    - `checked_at: str`
    - `collector: str` (e.g. `"custodian/0.9.53"`, `"aws-config"`, `"manual"`)
    - `module_version: str`
    - `policy_id: str | None`
    - `run_id: str`
    - `raw_artefact_uri: str | None`
    - `raw_artefact_sha256: str | None`
    - `config_snapshot_uri: str | None`
    - `config_snapshot_sha256: str | None`
    - `attested_by: str | None`
    - `note: str | None`

    Methods: `to_dict()` and `from_dict(d)`.
  - `result` enum: `pass, fail, not_applicable, error, manual_attested, not_assessed, supporting`.
  - `RunMeta(run_id, started_at, finished_at, module_version, kind, accounts: tuple, regions: tuple, tool_versions: dict)`, where `kind` ∈ {`aws`, `manual`}.
  - `new_run_id(now: datetime) -> str`, format `YYYYMMDDTHHMMSSZ`.
  - `class EvidenceStore(Protocol)`:
    - `put_raw(data: bytes, ext: str) -> tuple[str, str]` returns `(uri, sha256)`.
    - `read_raw(uri: str) -> bytes`
    - `write_run(meta: RunMeta, records: list[EvidenceRecord]) -> None`
    - `iter_runs() -> Iterator[RunMeta]`
    - `iter_records() -> Iterator[EvidenceRecord]`
  - `LocalStore(root: Path)` and `S3Store(bucket: str, prefix: str, session=None)`.
  - `open_store(spec: str) -> EvidenceStore`: `s3://bucket/prefix` → `S3Store`, anything else → `LocalStore`.

**Store layout** (same for both stores):
- `raw/<sha256>.<ext>` (content-addressed; writing an existing hash is a no-op)
- `runs/<run_id>/meta.json`
- `runs/<run_id>/records.jsonl`

Every record is validated against `evidence.schema.json` before writing. A run directory that already exists raises `FileExistsError`; runs are never overwritten. `S3Store` never calls a delete API.

- [ ] **Step 1: Write failing tests**
  - `test_put_raw_is_content_addressed`: the same bytes twice give the same uri and sha.
  - `test_write_and_read_back_run`
  - `test_run_never_overwritten`
  - `test_invalid_record_rejected` (`result: "ok"` → `ValueError` naming the field)
  - `test_s3_store_roundtrip`: moto `mock_aws`, bucket in `ap-south-1`.
  - `test_open_store_dispatch`
- [ ] **Step 2:** Run `pytest tests/test_evidence_store.py -v` → FAIL.
- [ ] **Step 3:** Implement. Install with `pip install -e '.[dev]'`.
- [ ] **Step 4:** Run `pytest -v` → PASS.
- [ ] **Step 5:** Commit `feat: evidence record and store`.

---

### Task 2: AWS mapping files and their validation

**Files:** Create `schemas/mapping.schema.json`, `src/bccm/mappings.py`, `mappings/aws/*.yaml` (the controls in the table in Task 3a/3b plus the manual-only ones below), `tests/test_mappings.py`. Modify `src/bccm/loader.py` (`Repo.mappings`), `src/bccm/validate.py`.

**Interfaces:**
- Produces:
  - `Mapping(control_id, cloud, custodian_policies: tuple[str, ...], collectors: tuple[str, ...], regions: str, manual_evidence: tuple[str, ...], coverage: str, note: str, path: str)`
  - `regions` ∈ {`all`, `india`, `non-india`, `global`}
  - `coverage` ∈ {`full`, `partial`, `none`}
  - `Repo.mappings: dict[tuple[str, str], Mapping]`, keyed by `(control_id, cloud)`. A missing `mappings/` directory means empty.
  - Mapping YAML keys are the field names above, minus `path`.

**Validation rules** (added to `validate_repo`):
1. `control_id` exists.
2. Every `custodian_policies` name exists as a policy `name` in `checks/custodian/<cloud>/*.yml`. Every `collectors` name is in `bccm.aws.collectors.COLLECTORS` (until Task 5, check against a placeholder tuple defined in `mappings.py`, which Task 5 replaces with an import).
3. A control with `automation: manual` must have `coverage: none` and no policies or collectors.
4. `coverage: full` requires ≥1 policy or collector.

**Manual-only AWS mapping files** (`coverage: none`, `manual_evidence` from the control's `evidence_required`): every control whose automation is `manual`. Partial controls not listed in Task 3a/3b get `coverage: none`, with a note "automation planned".

- [ ] **Step 1: Write failing tests**: one test per rule, `test_real_repo_mappings_validate`, and `test_every_control_has_aws_mapping` (all 52).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement the schema, loader, rules and mapping files. Mapping files for the Task 3a/3b controls may list policy names before the policy files exist. Rule 2 runs only when `checks/custodian/aws/` exists, and Task 3a turns it on for good by creating the directory.
- [ ] **Step 4:** Run `pytest -v` and `bccm validate` → PASS / exit 0.
- [ ] **Step 5:** Commit `feat: AWS control mappings`.

---

### Task 3a: Custodian policies — data localisation, network, logging

**Files:** Create `checks/custodian/aws/{ctl-dl-001,ctl-dl-003,ctl-net-001,ctl-net-002,ctl-net-003,ctl-log-001,ctl-log-002}.yml`, `tests/aws/conftest.py` (ThreadedMotoServer fixture, `AWS_ENDPOINT_URL` set for subprocesses), `tests/aws/test_policies_dl_net_log.py`, `tests/aws/policy_harness.py`. Modify `src/bccm/validate.py` (read-only lint).

**Interfaces:**
- Produces:
  - `run_policy_file(path: Path, region: str, outdir: Path, env: dict) -> dict[str, list[dict]]` in `tests/aws/policy_harness.py`. It wraps `custodian run --dryrun -s outdir -r region path` and returns the resources found for each policy name.
  - **Validate rule 8:** every policy in `checks/custodian/**` has no `actions` key and either no `mode` or `mode.type == "pull"`. A policy name must start with its file's control ID in lower case.
  - Every policy file passes `custodian validate`.

Each policy **finds violations**: zero resources means pass. The `regions` scope lives in the mapping file, not in the policy.

| Control | Policy names → violation | Mapping `regions` |
|---|---|---|
| CTL-DL-001 | `ctl-dl-001-<type>-outside-india` for types `ec2, ebs, rds, rds-cluster, dynamodb-table, lambda, efs, sqs, sns, kinesis, redshift, secrets-manager, ecr`: any resource exists. `ctl-dl-001-s3-outside-india`: bucket location not in Indian regions. | `non-india` (S3 policy: `global`) |
| CTL-DL-003 | `ctl-dl-003-backup-vault-outside-india`, `ctl-dl-003-ebs-snapshot-outside-india`, `ctl-dl-003-rds-snapshot-outside-india` | `non-india` |
| CTL-NET-001 | `ctl-net-001-sg-open-ingress` (0.0.0.0/0 or ::/0 on any port except 80, 443), `ctl-net-001-s3-public` (public-access block not fully on, or public grants), `ctl-net-001-rds-public`, `ctl-net-001-ebs-snapshot-public` | `india` (S3: `global`) |
| CTL-NET-002 | `ctl-net-002-ec2-in-default-vpc` | `india` |
| CTL-NET-003 | `ctl-net-003-alb-internet-facing-no-waf` | `india` |
| CTL-LOG-001 | `ctl-log-001-no-multiregion-trail` (account: no multi-region trail with global events and log-file validation) | `global` |
| CTL-LOG-002 | `ctl-log-002-log-group-retention-short` (retention set and < 180 days) | `india` |

The CTL-LOG-002 trail-bucket check (in India, retention ≥ 180 days) is a collector in Task 5.

- [ ] **Step 1: Write failing tests.**
  - For each policy moto supports: create one violating and one compliant resource on the moto server, then assert the policy returns exactly the violating one.
  - `test_every_policy_is_tested_or_declared_validate_only`: the harness keeps an explicit `VALIDATE_ONLY` set of names moto can't exercise (e.g. WAF association), and every policy name must be in the tested set or that set.
  - `test_all_policies_pass_custodian_validate`
  - `test_validate_rejects_policy_with_actions`: a tmp copy of the repo with an `actions: [delete]` policy gives a `bccm validate` error.
- [ ] **Step 2:** Run `pytest tests/aws -v` → FAIL. If c7n can't run against the moto server at all, stop and report BLOCKED with the error. Don't switch test strategy unilaterally.
- [ ] **Step 3:** Write the policies and rule 8. Use `custodian schema aws.<resource>` to find filter names.
- [ ] **Step 4:** Run `pytest -v` and `bccm validate` → PASS.
- [ ] **Step 5:** Commit `feat: custodian checks for localisation, network, logging`.

---

### Task 3b: Custodian policies — identity, keys, detection, patching, resilience

**Files:** Create `checks/custodian/aws/{ctl-iam-001,ctl-iam-002,ctl-iam-003,ctl-iam-005,ctl-kms-001,ctl-kms-002,ctl-kms-003,ctl-kms-004,ctl-inc-001,ctl-vul-002,ctl-bcp-001,ctl-bcp-002}.yml`, `tests/aws/test_policies_iam_kms_inc.py`.

**Interfaces:** Consumes the Task 3a harness and rule 8. Produces policy names used in the mappings.

| Control | Policy names → violation | Mapping `regions` |
|---|---|---|
| CTL-IAM-001 | `ctl-iam-001-console-user-no-mfa` | `global` |
| CTL-IAM-002 | `ctl-iam-002-policy-allows-all` (customer-managed policy granting `*` on `*`) | `global` |
| CTL-IAM-003 | `ctl-iam-003-root-no-mfa`, `ctl-iam-003-root-access-keys` | `global` |
| CTL-IAM-005 | `ctl-iam-005-unused-credentials` (password or access key unused for > `90` days; the value is a policy variable with default 90, noted in the mapping as a bank-adjustable default) | `global` |
| CTL-KMS-001 | `ctl-kms-001-ebs-unencrypted`, `-rds-unencrypted`, `-efs-unencrypted`, `-s3-no-default-encryption` | `india` (S3: `global`) |
| CTL-KMS-002 | `ctl-kms-002-alb-http-listener-no-redirect`, `ctl-kms-002-alb-tls-policy-below-1-2`, `ctl-kms-002-s3-allows-non-tls` | `india` (S3: `global`) |
| CTL-KMS-003 | `ctl-kms-003-cmk-rotation-disabled` | `india` |
| CTL-KMS-004 | `ctl-kms-004-no-active-cloudhsm` (account: no CloudHSM cluster in ACTIVE state) | `india` |
| CTL-INC-001 | `ctl-inc-001-guardduty-disabled`, `ctl-inc-001-securityhub-disabled` | `india` |
| CTL-VUL-002 | `ctl-vul-002-ec2-not-ssm-managed` | `india` |
| CTL-BCP-001 | `ctl-bcp-001-backup-copy-outside-india` (backup plan copy action to a non-Indian region) | `india` |
| CTL-BCP-002 | `ctl-bcp-002-rds-backups-disabled` (retention 0) | `india` |

- [ ] **Step 1:** Write failing tests with the same pattern as Task 3a, including the `VALIDATE_ONLY` coverage test.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Write the policies and update the mapping files (`coverage: full` for automatable controls, `partial` for partial ones).
- [ ] **Step 4:** Run `pytest -v` and `bccm validate` → PASS.
- [ ] **Step 5:** Commit `feat: custodian checks for identity, keys, detection, resilience`.

---

### Task 4: Custodian runner and normaliser

**Files:** Create `src/bccm/aws/{__init__,custodian_runner}.py`, `tests/aws/test_runner.py`.

**Interfaces:**
- Consumes `EvidenceStore`, `EvidenceRecord`, `Repo.mappings`.
- Produces:
  - `INDIAN_REGIONS = ("ap-south-1", "ap-south-2")`
  - `regions_for(scope: str, enabled: tuple[str, ...]) -> tuple[str, ...]`:
    - `global` → `("us-east-1",)`
    - `india` → the Indian regions that are enabled
    - `non-india` → the remaining enabled regions
    - `all` → all enabled regions
  - `run_custodian(repo: Repo, account: str, regions_enabled: tuple[str, ...], env: dict, store: EvidenceStore, run_id: str, workdir: Path) -> list[EvidenceRecord]`

**Algorithm:**
- For each AWS mapping with custodian policies, group the policies by policy file and run `custodian run --dryrun -s <workdir>/<account>/<region> -r <region> <file> -p <name>` for each region in `regions_for(mapping.regions)`.
- For each (policy, region):
  - Store the bytes of `resources.json` and `metadata.json` (as one JSON object `{"resources": …, "metadata": …}`) with `put_raw(…, "json")`.
  - Zero resources → one `pass` record with `resource_id=None`.
  - N resources → N `fail` records, with `resource_id` = the resource ARN if present, else the c7n id field.
  - A non-zero exit or missing output → one `error` record whose `note` holds the last stderr line (≤ 300 chars), and the run carries on.
- `collector="custodian/<c7n version>"`, `policy_id=<policy name>`.

- [ ] **Step 1: Write failing tests** (moto server):
  - `test_empty_result_writes_pass_record`
  - `test_violations_write_fail_per_resource`
  - `test_region_failure_records_error_and_continues`: make one region fail, e.g. via a bad endpoint env for that region.
  - `test_regions_for_scopes`
  - `test_runner_always_uses_dryrun`: patch the subprocess call and assert `--dryrun` is in every argv.
  - `test_raw_artefact_hash_matches_bytes`
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `pytest -v` → PASS.
- [ ] **Step 5:** Commit `feat: custodian runner and evidence normaliser`.

---

### Task 5: Native collectors and `bccm collect aws`

**Files:** Create `src/bccm/aws/{collectors,collect}.py`, `tests/aws/test_collectors.py`, `tests/aws/test_collect.py`. Modify `src/bccm/mappings.py` (import `COLLECTORS`), `src/bccm/cli.py`.

**Interfaces:**
- Consumes `run_custodian`, `regions_for`, `EvidenceStore`, `new_run_id`, `RunMeta`, `resolve`, `load_profile`.
- Produces:
  - `COLLECTORS: dict[str, Callable[[boto3.Session, str, str, EvidenceStore, str], list[EvidenceRecord]]]`. The arguments are session, account, control_id, store, run_id. Each collector reads only, and returns `not_assessed` with note `"<service> not enabled"` when its service is off (D7).
  - `collect_aws(repo, profile, store, role_name="bccm-readonly", base_session=None, workdir=None) -> RunMeta`
  - CLI: `bccm collect aws PROFILE --store SPEC [--role-name NAME]`. Uses `_load_valid_repo`. Exits 1 if the profile doesn't include `aws` in `clouds` or has no `in_scope_accounts`.

**Collectors and the controls they serve** (add each to the mapping's `collectors`):

| Collector | Control | Rule |
|---|---|---|
| `org-region-guardrail` | CTL-DL-002 | An Organizations SCP denies `aws:RequestedRegion` outside the Indian regions and is attached to the root or every OU containing in-scope accounts → `pass`. Not management-account access → `not_assessed` with a note. |
| `trail-bucket-retention` | CTL-LOG-002 | The S3 bucket of each multi-region trail is in an Indian region, and Object Lock default retention is ≥ 180 days or a lifecycle rule doesn't expire objects in < 180 days |
| `securityhub-findings` | CTL-VUL-001, CTL-INC-001 | Store raw active findings for the CIS standard. Each finding is `supporting`, unless its resource's AWS Config configuration item is fetched and stored too, in which case `pass` for `PASSED` compliance and `fail` for `FAILED` |
| `config-recorder-status` | CTL-LOG-001 | Recorder on and recording all resources in each Indian region → `supporting` (context only) |
| `macie-status` | CTL-DLC-001 | Macie enabled in the Indian regions → `supporting` |

**`collect_aws` flow:**
- Create the run id.
- For each `profile.in_scope_accounts`: assume `arn:aws:iam::<acct>:role/<role_name>` via STS from `base_session`, list enabled regions, call `run_custodian`, then call each collector named in the AWS mappings of the **scoped** controls (current and upcoming).
- Write one run with all records and `RunMeta(kind="aws", tool_versions={"c7n": …, "bccm": …})`.
- An assume-role failure for an account gives `error` records for every mapped control in that account, and the run carries on.

**Scope ruling:** v1 checks only `in_scope_accounts` (spec §11).

- [ ] **Step 1: Write failing tests** (moto):
  - one test per collector covering enabled and not-enabled
  - `test_native_finding_without_config_item_is_supporting`
  - `test_native_finding_with_config_item_can_pass`
  - `test_collect_writes_single_run_for_all_accounts`
  - `test_assume_role_failure_records_errors_and_continues`
  - `test_cli_rejects_profile_without_aws`
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement and update the mappings.
- [ ] **Step 4:** Run `pytest -v` and `bccm validate` → PASS.
- [ ] **Step 5:** Commit `feat: native AWS collectors and collect command`.

---

### Task 6: Manual evidence import

**Files:** Create `src/bccm/evidence/manual.py`, `tests/test_manual_evidence.py`. Modify `src/bccm/cli.py`.

**Interfaces:**
- Consumes `resolve`, `EvidenceStore`, `RunMeta`, `new_run_id`.
- Produces:
  - `MANIFEST_COLUMNS = ("control_id", "document_path", "description", "owner", "document_date", "attested_by", "attested_on")`
  - `write_manifest_template(scoped: ScopedControlSet, repo: Repo, out: Path) -> None`: an .xlsx with these columns. A second sheet `Controls` lists the scoped controls whose automation is `manual` or `partial`, with their `evidence_required`.
  - `import_manifest(manifest: Path, base_dir: Path, scoped: ScopedControlSet, store: EvidenceStore) -> RunMeta`
  - CLI:
    - `bccm evidence template PROFILE -o OUT.xlsx`
    - `bccm evidence import PROFILE MANIFEST --store SPEC [--base-dir DIR]`. `--base-dir` defaults to the manifest's folder.

**Import rules:**
1. Check **every row first**. Reject if `control_id` is not in the scoped set (current or upcoming), the file is missing, `document_date` or `attested_on` isn't ISO, or `attested_by` is empty.
2. On any bad row, raise `ValueError` listing every bad row as `row <n>: <reason>`. Nothing is written.
3. If all rows are good, `put_raw` each file (its extension kept) and write one run of `manual_attested` records: `collector="manual"`, `note` = description, `checked_at` = `attested_on` at 00:00Z.

- [ ] **Step 1: Write failing tests**
  - `test_template_lists_manual_and_partial_controls`
  - `test_import_writes_attested_records_with_hashes`
  - `test_bad_row_rejects_whole_import`: two bad rows; both reported, and the store is unchanged.
  - `test_out_of_scope_control_rejected`
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `pytest -v` → PASS.
- [ ] **Step 5:** Commit `feat: manual evidence manifest and import`.

---

### Task 7: Status aggregation, gap report, evidence-pack index, workbook status

**Files:** Create `src/bccm/status.py`, `src/bccm/outputs/{gap_report,evidence_index}.py`, `tests/test_status.py`, `tests/test_gap_and_index.py`. Modify `src/bccm/outputs/workbook.py` and `src/bccm/cli.py`.

**Interfaces:**
- Consumes `ScopedControlSet`, `EvidenceStore.iter_records/iter_runs`, `Repo.mappings`, `Repo.localisation_exceptions`.
- Produces:
  - `ControlStatus(control_id: str, status: str, counts: dict[str, int], latest_checked_at: str | None, records: tuple[EvidenceRecord, ...])`
  - `control_statuses(scoped: ScopedControlSet, repo: Repo, records: Iterable[EvidenceRecord], now: datetime) -> dict[str, ControlStatus]`
  - `write_gap_report(scoped, repo, statuses, out: Path, redactor=None) -> None`
  - `write_evidence_index(scoped, repo, statuses, out: Path, redactor=None) -> None`
  - `write_workbook(scoped, repo, out, statuses=None, redactor=None)`: the signature is extended, and `None` keeps the Plan 1 behaviour.
  - CLI:
    - `bccm gap-report PROFILE --store SPEC -o OUT.xlsx [--redacted]`
    - `bccm evidence-index PROFILE --store SPEC -o OUT.xlsx [--redacted]`
    - `bccm workbook … [--store SPEC] [--redacted]`
    - `--redacted` is wired in Task 8. Until then it's accepted and exits 1 with "redaction not available".

**Aggregation:**
1. **Latest wins.** The key is `(control_id, cloud, account, region, policy_id or collector, resource_id)`. Keep the record from the latest `run_id`. For `pass`/`error` records with `resource_id=None`, a newer run's result for the same key without `resource_id` replaces resource-level `fail` records from older runs too. In other words, compare at the `(…, policy_id)` level, and take the newest run that touched that check.
2. Ignore `supporting` and `not_assessed` records for status. They still count in `counts`.
3. **Staleness.** `manual_attested` records older than the control's frequency window are ignored for status (`daily` 2 days, `monthly` 31, `quarterly` 92, `annual` 366, `event` never stale). If only ignored attestations remain, the status is `stale`.
4. **Status by control automation:**
   - **automatable:**
     - `fail` if any fail
     - else `error` if any error
     - else `pass` if ≥1 pass
     - else `not_assessed`
   - **manual:**
     - `attested` if a fresh `manual_attested` record exists
     - else `stale` / `not_assessed`
   - **partial:**
     - `fail` / `error` as above
     - `pass` needs ≥1 automated pass **and** a fresh attestation
     - one of the two alone → `incomplete`
     - neither → `not_assessed` (or `stale`)

**Gap report** (.xlsx):
- **`Summary`**: the cover metadata from the workbook, counts per status, and the "does not certify compliance" line.
- **`Gaps`**: every current control whose status is not `pass`/`attested`. Sorted by severity (high → low), then status order `fail, error, stale, incomplete, not_assessed`, then control ID. Columns: control ID, title, severity, status, clauses, clause verification, failing resources (count), latest checked (IST), next action.
  - Next-action text by status:
    - `fail`: "Remediate failing resources"
    - `error`: "Fix collection error"
    - `stale`: "Refresh attestation"
    - `incomplete`: "Add missing automated or manual evidence"
    - `not_assessed`: "Collect evidence"
- **`Upcoming`**: the upcoming controls with their status.
- **`Localisation exceptions`**: the service, clouds, position and verification status of each exception.

**Evidence index** (.xlsx):
- One row per (clause, control) for scoped controls.
- Columns: clause ID, section ref, verification, control ID, status, evidence count by result, newest evidence date, evidence locations (run IDs and raw URIs; replaced by tokens when redacted).

**Workbook:** with `statuses`, the `Status` column shows the aggregated status and `Evidence link` shows the newest run ID.

- [ ] **Step 1: Write failing tests**
  - `test_latest_run_wins`
  - `test_error_beats_pass`
  - `test_partial_needs_both`
  - `test_stale_attestation`
  - `test_supporting_ignored_for_status`
  - `test_gap_report_sorted_and_excludes_passes`
  - `test_gap_report_lists_localisation_exceptions`
  - `test_evidence_index_rows_per_clause_control`
  - `test_workbook_status_from_evidence`
  - `test_no_output_claims_compliance` (extended to the new outputs)
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `pytest -v` → PASS.
- [ ] **Step 5:** Commit `feat: control status, gap report, evidence index`.

---

### Task 8: Redaction and GRC export

**Files:** Create `src/bccm/outputs/{redact,grc_export}.py`, `tests/test_redact.py`, `tests/test_grc_export.py`. Modify `src/bccm/cli.py` to wire `--redacted` for workbook, gap-report, evidence-index and grc-export.

**Interfaces:**
- Produces:
  - `class Redactor`:
    - `__init__(key: bytes)`
    - `token(value: str, kind: str) -> str`
    - `text(s: str | None) -> str | None` masks every pattern in Global Constraints inside free text.
    - `record(r: EvidenceRecord) -> dict` returns the redacted dict without `raw_artefact_uri` or `config_snapshot_uri`.
  - `redactor_from_env() -> Redactor`: raises `RuntimeError("BCCM_REDACTION_KEY not set or shorter than 32 bytes")`.
  - `write_grc_export(scoped, repo, statuses, out_dir: Path, redactor=None) -> None` writes:
    - `controls.csv`: id, title, domain, severity, automation, status, clauses
    - `clauses.csv`: id, source, section_ref, effective_from, verification_status, official_url
    - `evidence.jsonl`: one record dict per line, redacted when a redactor is given
    - `manifest.json`: module_version, register_date, generated_at, redacted flag
  - CLI `bccm grc-export PROFILE --store SPEC -o DIR [--redacted]`
- Redacted file names get the suffix `-redacted` (e.g. `gap-report-redacted.xlsx`, `grc-export-redacted/`).
- Every output generator routes all cell or text values through `redactor.text` when a redactor is given.

- [ ] **Step 1: Write failing tests**
  - `test_tokens_are_stable_and_keyed`: same key gives the same token; a different key gives a different one.
  - `test_ids_inside_free_text_are_masked`: an ARN, a 12-digit account and `i-0abc…` inside a note.
  - `test_redacted_outputs_contain_no_raw_ids`: generate all four outputs redacted from a store seeded with realistic records, then scan every cell, every CSV/JSONL line and the docx text with the Global Constraints regexes, and expect zero hits.
  - `test_redacted_without_key_exits_1`
  - `test_grc_export_files_and_columns`
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `pytest -v` → PASS.
- [ ] **Step 5:** Commit `feat: redacted outputs and GRC export`.

---

### Task 9: CloudFormation deployment and container image

**Files:** Create `deploy/aws/compliance-account.yaml`, `deploy/aws/member-readonly-role.yaml`, `deploy/aws/baseline-optional/{config-recorder,securityhub-cis,guardduty,org-trail}.yaml`, `deploy/aws/README.md`, `Dockerfile`, `.dockerignore`, `tests/test_deploy_aws.py`.

**`compliance-account.yaml`** (deployed by the bank in its dedicated compliance account):
- **Rules:** `AWS::Region` must be `ap-south-1` or `ap-south-2`.
- **Parameters:** `EvidenceRetentionDays` (Number, no default, MinValue 180), `ImageUri`, `ScheduleExpression` (default `cron(30 20 * * ? *)`, which is 02:00 IST), `OrgId`, `ProfileS3Key`.
- **Evidence bucket:**
  - `ObjectLockEnabled: true`, default retention `COMPLIANCE` mode for `EvidenceRetentionDays`
  - versioning on and all public access blocked
  - SSE-KMS with a CMK that has rotation enabled
  - bucket policy denying `aws:SecureTransport=false` and denying `s3:PutBucketObjectLockConfiguration`/`s3:DeleteObject*` to everyone except a break-glass role named by a parameter
- **Runtime:** ECR repository, ECS cluster, Fargate task definition running `bccm collect aws` then `bccm gap-report` into the bucket, and an EventBridge schedule rule.
- **Task role:**
  - `sts:AssumeRole` only on `arn:aws:iam::*:role/bccm-readonly` with `aws:PrincipalOrgID` = `OrgId`
  - `s3:PutObject`/`s3:GetObject`/`s3:ListBucket` only on the evidence bucket
  - `secretsmanager:GetSecretValue` only on the redaction-key secret
- **Redaction key:** a Secrets Manager secret holding a generated 64-hex key.
- **Logs:** a CloudWatch log group with retention 365.

**`member-readonly-role.yaml`** (deployed via a StackSet to in-scope accounts):
- Role `bccm-readonly`, trusting only the compliance-account task role ARN (parameter).
- Managed policy `arn:aws:iam::aws:policy/SecurityAudit`, plus an inline policy for the `Get*/List*/Describe*` calls the checks need that SecurityAudit lacks. The implementer lists them from failing collector tests.
- An **explicit Deny** on `s3:GetObject`, `dynamodb:GetItem`, `dynamodb:Query`, `dynamodb:Scan`, `secretsmanager:GetSecretValue`, `kms:Decrypt`, `rds-data:*`, `ssm:GetParameter*`.

**`baseline-optional/`:** separate stacks the bank may run under its own change approval (D7): Config recorder, Security Hub with the CIS standard, a GuardDuty detector, an organization trail to a bucket in an Indian region with Object Lock. The README states they change the bank's environment and cost.

**`Dockerfile`:** `python:3.12-slim`, installs the package with pinned deps, `ENTRYPOINT ["bccm"]`, runs as a non-root user.

- [ ] **Step 1: Write failing tests** (parse with `cfnlint.decode`):
  - `test_templates_pass_cfn_lint`
  - `test_region_rule_restricts_to_india`
  - `test_bucket_object_lock_compliance_mode`
  - `test_member_role_allows_only_read_actions`: every allowed action in inline policies matches `^[a-z0-9-]+:(Get|List|Describe|BatchGet|Search|Lookup)` or is in SecurityAudit by managed ARN.
  - `test_member_role_has_explicit_data_deny` (the exact list above)
  - `test_task_role_s3_scoped_to_evidence_bucket`
  - `test_baseline_templates_separate_from_runtime`: the runtime templates create no Config, Security Hub, GuardDuty or CloudTrail resources.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Write the templates, README and Dockerfile. Docker may not be available here, so the Dockerfile is checked by review only. Say so in the report.
- [ ] **Step 4:** Run `pytest -v` → PASS.
- [ ] **Step 5:** Commit `feat: AWS in-tenancy deployment templates`.

---

### Task 10: Signed release packages

**Files:** Create `src/bccm/release.py`, `tests/test_release.py`. Modify `src/bccm/cli.py` and `pyproject.toml` (add `cryptography>=42`).

**Interfaces:**
- Produces:
  - `build_release(repo_root: Path, out_dir: Path) -> Path` builds `bccm-<version>.tar.gz` containing `src/ schemas/ registers/ controls/ overlays/ mappings/ checks/ deploy/ profiles/examples/ docs/change-watch.md Dockerfile pyproject.toml README.md CHANGELOG.md`, with deterministic ordering, mtime 0 and owner 0. It also writes `SHA256SUMS` and `RELEASE_NOTES.md` (the CHANGELOG section for this version). It refuses if `bccm validate` has errors.
  - `keygen(private_out: Path, public_out: Path) -> None` (Ed25519, PEM)
  - `sign_release(out_dir: Path, private_key: Path) -> Path` writes `SHA256SUMS.sig`
  - `verify_release(out_dir: Path, public_key: Path) -> None` raises `ValueError` on a bad signature or a hash mismatch
  - CLI:
    - `bccm release build -o DIR`
    - `bccm release keygen --private PATH --public PATH`
    - `bccm release sign DIR --key PATH`
    - `bccm release verify DIR --pubkey PATH` (exit 0 / 1)
- Private keys never go in the repo. `.gitignore` gets `*.key`, `*-private.pem`.

- [ ] **Step 1: Write failing tests**
  - `test_build_is_deterministic` (two builds, same sha)
  - `test_sign_and_verify`
  - `test_tampered_archive_fails_verify`
  - `test_wrong_key_fails_verify`
  - `test_build_refuses_invalid_repo`
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `pytest -v` → PASS.
- [ ] **Step 5:** Commit `feat: signed release packages`.

---

### Task 11: End-to-end run against moto

**Files:** Create `tests/aws/test_end_to_end.py`.

**Interfaces:** Consumes every CLI command above.

The test:
1. Runs a moto server with an Organization and two member accounts. One account is seeded with violations (open SG, unencrypted EBS, a bucket in `us-east-1`); the other is clean.
2. Runs `bccm collect aws` → `bccm evidence import` (one manual attestation) → `bccm gap-report` → `bccm evidence-index` → `bccm grc-export --redacted` through `CliRunner`, all against a `LocalStore`.

Assertions:
- CTL-NET-001, CTL-KMS-001 and CTL-DL-001 are `fail`.
- The attested manual control is `attested`.
- Every gap-report row has a status from the fixed list.
- The redacted export passes the Task 8 regex scan.
- The store has exactly two runs.

- [ ] **Step 1:** Write the test.
- [ ] **Step 2:** Run. Expected: PASS if Tasks 1–10 integrate. Any failure is an integration bug; fix it in the owning module with its own unit test.
- [ ] **Step 3:** Commit `test: AWS end-to-end evidence flow`.

---

### Task 12: Docs, CI and 0.2.0

**Files:** Modify `README.md`, `CHANGELOG.md`, `src/bccm/__init__.py` (`__version__ = "0.2.0"`), `pyproject.toml` (`version = "0.2.0"`), `.github/workflows/ci.yml` (add `cfn-lint deploy/aws/**/*.yaml`). Create `docs/aws-runbook.md`.

**`docs/aws-runbook.md`** covers, for the bank's cloud team:
1. Verify the release signature.
2. Build and push the image to the ECR repo.
3. Deploy `compliance-account.yaml` in an Indian region.
4. Deploy the member role via StackSet to the in-scope accounts.
5. Upload the engagement profile.
6. Optionally deploy the baseline stacks.
7. Run once manually.
8. Read the gap report.
9. Give consultants redacted outputs only.
10. Upgrade: deploy the new image and template; evidence is untouched.

- [ ] **Step 1:** Write `test_version_is_0_2_0` and `test_runbook_mentions_redacted_only_and_signature_check` (the strings "--redacted" and "release verify" are present).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Write the docs, the version bump, the CHANGELOG `0.2.0 — <date>` entry, and the CI step.
- [ ] **Step 4:** Run `pytest -v` and `bccm validate` → PASS.
- [ ] **Step 5:** Commit `chore: AWS runbook, CI and 0.2.0`.
