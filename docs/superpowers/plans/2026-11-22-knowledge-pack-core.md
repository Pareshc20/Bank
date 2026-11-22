# Knowledge Pack Core Implementation Plan (Plan 1 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the regulation register, master control list, bank-type/activity overlay mechanism, scoping resolver, and the first generated outputs (audit-readiness workbook, proposal compliance-mapping section, offering description) for Scheduled Commercial Banks — usable in audits and bids without any cloud automation.

**Architecture:** All regulatory content lives as YAML in a git repo, validated against JSON Schemas plus cross-reference rules. A Python package (`bccm`) loads the content, applies overlays for a given engagement profile, and generates Excel/Word outputs. Every clause carries a verification status; outputs show unverified clauses visibly and the proposal output uses verified clauses only.

**Tech Stack:** Python ≥3.11, PyYAML, ruamel.yaml (round-trip edits), jsonschema, click, openpyxl, python-docx, pytest. All MIT/BSD/Apache licensed.

**Spec:** `docs/superpowers/specs/2026-11-22-bank-cloud-compliance-module-design.md`

**Later plans (not in this one):** Plan 2 — evidence schema, manual-evidence import, redacted exports, AWS checks/collectors/IaC, gap report, evidence-pack index, GRC export. Plan 3 — Azure, GCP, OCI. Plan 4 — SEBI overlay content and additional bank-type overlays.

## Global Constraints

- Repository root: `/home/user/bccm` (git repo). Package code in `src/bccm/`, tests in `tests/`, content dirs at repo root exactly as spec §8.1: `registers/`, `controls/`, `overlays/bank-types/`, `overlays/activities/`, `schemas/`, `profiles/examples/`, `bids/`, `CHANGELOG.md`.
- Only primary sources count: `official_url` must be on `rbi.org.in`, `sebi.gov.in`, `cert-in.org.in`, `meity.gov.in`, or `egazette.gov.in` (validator enforces the host list).
- Every clause has `verification_status` ∈ {`unverified`, `verified`, `superseded`}; `verified_by` and `verified_on` are required when `verified`.
- **No clause is seeded as `verified`.** Verification is done by the compliance lead / external counsel (spec D8) using `bccm mark-verified`, never by the implementer.
- `summary` fields are in our own words, never pasted legal text.
- Proposal outputs contain **verified clauses only**.
- Outputs never state the bank "is compliant"; they state what is mapped, with status and verification.
- Every output shows `module_version` (from `bccm.__version__`) and `register_date` (from `registers/REGISTER.yaml`).
- Dates in YAML are ISO `YYYY-MM-DD`. The loader converts YAML date objects to ISO strings before schema validation.
- Control IDs match `^CTL-[A-Z]{2,4}-\d{3}$`; clause IDs match `^[A-Z]+(-[A-Z]+)*-\d{2}$`.
- Dependencies: permissive licences only (MIT, BSD, Apache-2.0).

## Review Focus

1. **A control cites a clause ID that doesn't exist (typo).** Expect `bccm validate` to fail naming the control ID, the file, and the missing clause ID. → test in Task 2 (`test_unknown_clause_reference_reported_with_file`).
2. **A control cites only superseded clauses.** Expect a validation error, so a release can't silently cite a superseded circular. → test in Task 2 (`test_control_citing_only_superseded_clauses_fails`).
3. **A control has a mix of verified and unverified clauses in a proposal.** Expect the control to appear with only its verified clauses listed and no unverified clause ID anywhere in the document. → test in Task 6 (`test_mixed_control_lists_only_verified_clauses`).
4. **Two overlays change the same field of the same control to different values, or one modifies a control another marks not applicable.** Expect a `ResolveConflict` naming both overlays and the control, not last-writer-wins. → tests in Task 4.
5. **`mark-verified` on a hand-edited YAML file.** Expect comments, key order and other clauses to survive unchanged; an invalid date is rejected without writing. → test in Task 5 (`test_mark_verified_preserves_comments_and_order`).

---

## File Structure

```
bccm/
  pyproject.toml
  README.md
  CHANGELOG.md
  docs/superpowers/specs/…          # copied from /home/user/docs
  docs/superpowers/plans/…
  docs/change-watch.md              # Task 5
  registers/REGISTER.yaml           # register_date
  registers/regulations/*.yaml      # Task 3
  registers/localisation_exceptions.yaml  # Task 3
  controls/<domain>.yaml            # Task 3, one file per domain, list of controls
  overlays/bank-types/scb.yaml      # Task 4
  overlays/activities/sebi-qualified-re.yaml  # Task 4 (skeleton)
  schemas/{regulation,control,overlay,profile,localisation_exceptions,bid_responses}.schema.json
  profiles/examples/scb-aws-payments.yaml
  bids/example/responses.yaml
  src/bccm/__init__.py              # __version__ = "0.1.0"
  src/bccm/model.py                 # dataclasses
  src/bccm/loader.py                # YAML → models + schema validation
  src/bccm/validate.py              # cross-reference rules
  src/bccm/resolver.py              # overlays + scoping
  src/bccm/verify.py                # verify-report, mark-verified
  src/bccm/outputs/workbook.py
  src/bccm/outputs/proposal.py
  src/bccm/outputs/offering.py
  src/bccm/cli.py
  tests/fixtures/mini_repo/…        # tiny self-contained content repo for unit tests
  tests/test_*.py
```

---

### Task 1: Repo scaffold, schemas, models and loader

**Files:**
- Create: `pyproject.toml`, `.gitignore` (includes `out/`), `README.md`, `CHANGELOG.md`, `src/bccm/__init__.py`, `src/bccm/model.py`, `src/bccm/loader.py`, `src/bccm/cli.py`, `schemas/*.schema.json` (all six), `registers/REGISTER.yaml`, `tests/fixtures/mini_repo/` (one regulation with 3 clauses, 2 controls, `overlays/bank-types/scb.yaml` with empty lists, `REGISTER.yaml`), `tests/test_loader.py`
- Copy: `/home/user/docs/` → `/home/user/bccm/docs/`

**Interfaces:**
- Produces (`bccm.model`, all `@dataclass(frozen=True)`):
  - `Clause(id: str, source_id: str, title: str, section_ref: str | None, effective_from: str | None, summary: str, applies_to_bank_types: tuple[str, ...], applies_to_activities: tuple[str, ...], superseded_by: str | None, verification_status: str, verified_by: str | None, verified_on: str | None)`
  - `Regulation(source_id: str, title: str, issuer: str, circular_no: str | None, issue_date: str | None, official_url: str, clauses: tuple[Clause, ...], path: str)`
  - `Responsibility(bank: tuple[str, ...], itsp: tuple[str, ...], csp: tuple[str, ...])` — values from {"R","A","C","I"}
  - `Control(id, title, objective, domain, clauses: tuple[str, ...], responsibility: Responsibility, automation, frequency, effective_from: str | None, evidence_required: tuple[str, ...], last_reviewed: str, severity, severity_rationale, severity_approved: bool, solution_response: str, applies_when_flags: tuple[str, ...], path: str)`
  - `Overlay(id: str, kind: str, add: tuple[Control, ...], modify: tuple[dict, ...], not_applicable: tuple[dict, ...], path: str)` — `kind` ∈ {"bank-type","activity"}; `modify` items `{control_id, set: {field: value}}`; `not_applicable` items `{control_id, reason, clause_ref}`
  - `Profile(bank_name: str, bank_type: str, activities: tuple[str, ...], clouds: tuple[str, ...], in_scope_accounts: tuple[str, ...], workload_flags: tuple[str, ...], as_of_date: str)`
  - `Repo(root: Path, register_date: str, regulations: tuple[Regulation, ...], controls: tuple[Control, ...], overlays: dict[str, Overlay])` with `clause(id) -> Clause` and `control(id) -> Control` lookups (raise `KeyError`)
- Produces (`bccm.loader`): `load_repo(root: Path) -> Repo`, `load_profile(path: Path) -> Profile`; raise `SchemaError(path: str, message: str)` on any schema failure.
- Produces (`bccm.cli`): click group `main` registered as console script `bccm`, global option `--repo PATH` (default `.`).

Schema values to pin:
- `domain` enum: `GOV, DD, CON, DL, IAM, KMS, LOG, INC, VUL, NET, BCP, EXIT, CONC, DLC, PRIV, AUD` (spec §7 rows 1–16 in order).
- `automation` enum: `automatable, partial, manual`. `frequency` enum: `continuous, daily, monthly, quarterly, annual, event`. `severity` enum: `high, medium, low`.
- `issuer` enum: `RBI, SEBI, CERT-In, MeitY, Parliament`.
- `bank_type` enum (profile and clause applicability): `scb, sfb, pb, ucb, lab, rrb, all`.
- `clouds` enum: `aws, azure, gcp, oci`.
- `workload_flags` enum: `payment_data, personal_data, critical_system`.

- [ ] **Step 1:** `git init /home/user/bccm`, copy `/home/user/docs` into it, create `pyproject.toml` (deps above, `requires-python = ">=3.11"`, `[project.scripts] bccm = "bccm.cli:main"`), `pip install -e '.[dev]'`.
- [ ] **Step 2: Write failing tests** in `tests/test_loader.py`:
  - `test_load_mini_repo_counts`: `load_repo(MINI)` → 1 regulation, 3 clauses, 2 controls, `register_date == "2026-11-22"`.
  - `test_yaml_dates_become_iso_strings`: a clause with unquoted `effective_from: 2026-04-10` loads as `"2026-04-10"` (str).
  - `test_schema_error_names_file`: copy mini repo to `tmp_path`, set a control's `automation: sometimes` → `SchemaError` whose `path` ends with the control file name and message contains `automation`.
  - `test_load_profile`: example profile loads with `bank_type == "scb"`.
- [ ] **Step 3:** Run `pytest tests/test_loader.py -v` → FAIL (module not found).
- [ ] **Step 4:** Write the six schemas, `model.py`, `loader.py` (walk `registers/regulations/*.yaml`, `controls/*.yaml`, `overlays/**/*.yaml`; validate each file against its schema with `jsonschema.Draft202012Validator`), and a `cli.py` group with no commands yet.
- [ ] **Step 5:** Run `pytest -v` → PASS.
- [ ] **Step 6:** Commit `feat: scaffold repo, schemas, models and loader`.

---

### Task 2: Cross-reference validation and `bccm validate`

**Files:**
- Create: `src/bccm/validate.py`, `tests/test_validate.py`
- Modify: `src/bccm/cli.py` (add `validate`)

**Interfaces:**
- Consumes: `load_repo`, `Repo`, `SchemaError`.
- Produces: `Finding(level: str, path: str, subject_id: str, message: str)` with `level` ∈ {"error","warning"}; `validate_repo(repo: Repo) -> list[Finding]`. CLI `bccm validate` prints one line per finding as `LEVEL path subject_id: message`, exits 1 if any error (or a `SchemaError`), else 0.

Rules (each its own error message):
1. Clause and control IDs unique across the repo; IDs match the Global Constraints patterns.
2. Every `control.clauses` entry resolves to a clause.
3. `official_url` host is in the primary-source list.
4. `verified` clauses have `verified_by` and `verified_on`; `superseded` clauses have `superseded_by` that resolves to an existing clause.
5. A control whose clauses are all `superseded` → error; a control citing some superseded clauses → warning.
6. Each control's responsibility has exactly one party containing "A".
7. Every overlay `modify`/`not_applicable` `control_id` resolves to a baseline control or one added by an overlay.

- [ ] **Step 1: Write failing tests**, one per rule, each building a modified copy of the mini repo in `tmp_path`. Include `test_unknown_clause_reference_reported_with_file` (finding's `path` is the control file, `subject_id` is the control ID, message contains the missing clause ID), `test_control_citing_only_superseded_clauses_fails`, `test_secondary_source_url_rejected` (url `https://taxguru.in/...`), `test_two_accountable_parties_rejected`, and `test_clean_mini_repo_has_no_findings`.
- [ ] **Step 2:** `pytest tests/test_validate.py -v` → FAIL.
- [ ] **Step 3:** Implement `validate_repo` and the CLI command.
- [ ] **Step 4:** `pytest -v` → PASS; `bccm --repo tests/fixtures/mini_repo validate` exits 0.
- [ ] **Step 5:** Commit `feat: cross-reference validation`.

---

### Task 3: Seed the SCB regulation register and master control list

Content only. Everything is seeded `unverified`; `section_ref: null` is allowed only while `unverified` (add that as a schema `if/then`). Use the official index page of the issuer where the exact document URL isn't yet confirmed (e.g. `https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx`) — verifiers replace it with the document URL.

**Files:**
- Create: `registers/regulations/{rbi-out-scb-2025,rbi-itg-2023,rbi-csf-2016,rbi-psd-2018,certin-2022,dpdp-2023,itact-2000,sebi-cscrf-2024}.yaml`, `registers/localisation_exceptions.yaml`, `controls/{gov,dd,con,dl,iam,kms,log,inc,vul,net,bcp,exit,conc,dlc,priv,aud}.yaml`, `profiles/examples/scb-aws-payments.yaml`, `tests/test_content.py`

**Interfaces:**
- Consumes: `load_repo`, `validate_repo`.
- Produces: the content IDs below, used by later tasks' tests.

**Regulation sources and clause IDs** (title in our words; `applies_to_bank_types: [scb]` unless noted; SEBI clauses have `applies_to_bank_types: [all]` and `applies_to_activities: [sebi-qualified-re]`):

| File / source_id | Clause IDs → topic |
|---|---|
| `RBI-OUT` (Commercial Banks – Managing Risks in Outsourcing Directions, 2025) | 01 board-approved IT outsourcing policy · 02 materiality assessment · 03 CSP due diligence · 04 contract minimum terms · 05 audit/inspection rights of bank and RBI over provider and subcontractors · 06 subcontracting controls · 07 concentration risk · 08 data lifecycle incl. deletion · 09 IAM agreed with CSP · 10 BCP and exit strategy · 11 incident reporting by provider · 12 existing contracts compliant at renewal or by 2026-04-10 (`effective_from: 2026-04-10`) |
| `RBI-ITG` (IT Governance, Risk, Controls and Assurance Practices, 2023; `effective_from: 2024-04-01`) | 01 IT Strategy Committee · 02 Head of IT · 03 IT and IS risk management · 04 access control and privileged access · 05 audit logging and monitoring · 06 change and patch management · 07 BCP/DR and drills · 08 vendor/third-party management · 09 IS audit · 10 vulnerability assessment and pen testing · 11 cryptographic controls |
| `RBI-CSF` (Cyber Security Framework in Banks, 2016) | 01 board-approved cyber security policy · 02 C-SOC · 03 cyber incident reporting to RBI · 04 baseline cyber controls |
| `RBI-PSD` (Storage of Payment System Data, 2018) | 01 payment system data stored only in India · 02 data processed abroad brought back and deleted abroad within the FAQ timeline |
| `CERTIN` (CERT-In Directions, 28 Apr 2022) | 01 report incidents within 6 hours · 02 retain ICT logs 180 days within India · 03 time sync to NIC/NPL NTP · 04 designated point of contact |
| `DPDP` (DPDP Act 2023 + Rules 2025; `issuer: Parliament`) | 01 reasonable security safeguards · 02 breach notification to Board and data principals · 03 processor engaged under contract · 04 notice and consent · 05 retention and erasure · 06 SDF: DPIA and periodic audit (`effective_from: 2027-05-13`) — 01–05 also `effective_from: 2027-05-13` |
| `ITACT` (IT Act 2000) | 01 reasonable security practices (s.43A) · 02 protected system / CII obligations where notified |
| `SEBI-CSCRF` (CSCRF 2024 incl. cloud framework annex) | 01 RE remains responsible for outsourced/cloud compliance · 02 cloud data localisation · 03 dedicated HSM for MIIs and Qualified REs · 04 risk evaluation before hosting critical applications on cloud |

**Controls** (one per row; `responsibility` A is the bank for all — R splits noted as B=bank, I=ITSP, C=CSP; `applies_when` blank = always):

| ID | Title | Clauses | Automation | Severity | R | Applies when |
|---|---|---|---|---|---|---|
| CTL-GOV-001 | Board-approved IT outsourcing and cloud policy | RBI-OUT-01, RBI-ITG-01 | manual | high | B | |
| CTL-GOV-002 | Materiality assessment of each cloud arrangement | RBI-OUT-02 | manual | high | B | |
| CTL-GOV-003 | Risk assessment before cloud adoption | RBI-ITG-03, SEBI-CSCRF-04 | manual | high | B,I | |
| CTL-GOV-004 | Board-approved cyber security policy | RBI-CSF-01 | manual | high | B | |
| CTL-DD-001 | CSP certifications reviewed (ISO 27001/27017/27018, SOC 1/2, PCI DSS) | RBI-OUT-03 | partial | medium | B,I | |
| CTL-DD-002 | Financial and operational due diligence of CSP and ITSP | RBI-OUT-03, RBI-ITG-08 | manual | medium | B | |
| CTL-CON-001 | Audit and inspection rights for bank and RBI | RBI-OUT-05 | manual | high | B | |
| CTL-CON-002 | Contract minimum terms incl. data ownership, breach notice, governing law | RBI-OUT-04, DPDP-03 | manual | high | B | |
| CTL-CON-003 | Subcontracting approval and visibility | RBI-OUT-06 | manual | medium | B,I | |
| CTL-CON-004 | Existing contracts updated to 2025 directions | RBI-OUT-12 | manual | high | B | |
| CTL-DL-001 | In-scope data only in Indian regions | RBI-PSD-01, SEBI-CSCRF-02 | automatable | high | B,I,C | payment_data |
| CTL-DL-002 | Region guardrails enforced at organisation level | RBI-PSD-01 | automatable | high | B,I | payment_data |
| CTL-DL-003 | Backups, replicas and DR copies only in India | RBI-PSD-01 | automatable | high | B,I | payment_data |
| CTL-DL-004 | Offshore processing returned and deleted per timeline | RBI-PSD-02 | manual | medium | B | payment_data |
| CTL-IAM-001 | MFA for all human cloud users | RBI-ITG-04, RBI-OUT-09 | automatable | high | B,I | |
| CTL-IAM-002 | Least privilege and no wildcard admin grants | RBI-ITG-04 | automatable | high | B,I | |
| CTL-IAM-003 | Root / break-glass accounts controlled and monitored | RBI-ITG-04 | automatable | high | B,I | |
| CTL-IAM-004 | Periodic access reviews | RBI-ITG-04 | partial | medium | B | |
| CTL-IAM-005 | Joiner/mover/leaver deprovisioning | RBI-ITG-04 | partial | medium | B,I | |
| CTL-KMS-001 | Encryption at rest for in-scope stores | RBI-ITG-11, DPDP-01 | automatable | high | B,I | |
| CTL-KMS-002 | Encryption in transit (TLS 1.2+) | RBI-ITG-11 | automatable | high | B,I | |
| CTL-KMS-003 | Customer-managed keys with rotation | RBI-ITG-11 | automatable | medium | B,I | |
| CTL-KMS-004 | Dedicated HSM where required | SEBI-CSCRF-03 | automatable | high | B,I,C | |
| CTL-LOG-001 | Audit logging on in all accounts and regions | RBI-ITG-05 | automatable | high | B,I | |
| CTL-LOG-002 | Logs immutable and retained ≥180 days in India | CERTIN-02, RBI-ITG-05 | automatable | high | B,I | |
| CTL-LOG-003 | Time synchronised to NIC/NPL NTP | CERTIN-03 | partial | medium | B,I | |
| CTL-LOG-004 | Logs integrated with SOC | RBI-CSF-02 | partial | high | B,I | |
| CTL-INC-001 | Security alerting configured | RBI-CSF-02, RBI-ITG-05 | automatable | high | B,I | |
| CTL-INC-002 | Incident reporting to RBI and CERT-In within deadlines | RBI-CSF-03, CERTIN-01, RBI-OUT-11 | partial | high | B,I | |
| CTL-INC-003 | Designated CERT-In point of contact | CERTIN-04 | manual | low | B | |
| CTL-INC-004 | Personal data breach notification | DPDP-02 | manual | high | B,I | personal_data |
| CTL-VUL-001 | CIS benchmark configuration baseline | RBI-CSF-04 | automatable | medium | B,I | |
| CTL-VUL-002 | Patching of cloud workloads | RBI-ITG-06 | automatable | high | B,I | |
| CTL-VUL-003 | VAPT performed and findings closed | RBI-ITG-10 | manual | high | B | |
| CTL-NET-001 | No unintended public exposure | RBI-CSF-04 | automatable | high | B,I | |
| CTL-NET-002 | Network segmentation and private endpoints | RBI-CSF-04 | automatable | medium | B,I | |
| CTL-NET-003 | WAF and DDoS protection on internet-facing services | RBI-CSF-04 | automatable | medium | B,I | |
| CTL-BCP-001 | DR site in India with defined RTO/RPO | RBI-ITG-07, RBI-OUT-10 | partial | high | B,I | |
| CTL-BCP-002 | Backup configuration and restore tested | RBI-ITG-07 | partial | high | B,I | |
| CTL-BCP-003 | DR drills performed | RBI-ITG-07 | manual | high | B | |
| CTL-EXIT-001 | Documented and tested exit plan | RBI-OUT-10 | manual | high | B,I | |
| CTL-EXIT-002 | Data return and deletion at exit | RBI-OUT-08 | manual | medium | B,I,C | |
| CTL-CONC-001 | Concentration risk assessment | RBI-OUT-07 | manual | medium | B | |
| CTL-CONC-002 | CSP subcontractor visibility | RBI-OUT-06 | manual | low | B | |
| CTL-DLC-001 | Data classification and discovery | RBI-OUT-08 | partial | medium | B,I | |
| CTL-DLC-002 | Retention and secure deletion | RBI-OUT-08, DPDP-05 | partial | medium | B,I | |
| CTL-PRIV-001 | Notice and consent records | DPDP-04 | manual | medium | B | personal_data |
| CTL-PRIV-002 | DPIA and periodic data audit (SDF) | DPDP-06 | manual | high | B | personal_data |
| CTL-PRIV-003 | Reasonable security practices (IT Act) | ITACT-01 | manual | medium | B | personal_data |
| CTL-AUD-001 | Annual IS audit covering cloud | RBI-ITG-09 | manual | high | B | |
| CTL-AUD-002 | RBI inspection evidence pack maintained | RBI-OUT-05 | manual | high | B,I | |
| CTL-AUD-003 | CII obligations met where systems notified | ITACT-02 | manual | medium | B | critical_system |

Each control also gets: `objective` (one sentence), `frequency` (automatable → `daily`, partial → `monthly`, manual → `annual` unless `event` fits better, e.g. INC-002, INC-004), `evidence_required` (1–3 items), `last_reviewed: 2026-11-22`, `severity_rationale` (one sentence), `severity_approved: false`, `solution_response` (1–2 sentences on how the module/our services support it; never "ensures compliance").

`localisation_exceptions.yaml`: entries `{service, clouds, position, verification_status: unverified}` for: identity (IAM / Entra ID / Cloud Identity / OCI IAM), DNS, CDN edge caches, CSP support and telemetry.

Example profile `scb-aws-payments.yaml`: `bank_name: Example Bank`, `bank_type: scb`, `activities: []`, `clouds: [aws]`, `in_scope_accounts: ["111111111111"]`, `workload_flags: [payment_data, personal_data]`, `as_of_date: 2026-11-22`.

- [ ] **Step 1: Write failing tests** in `tests/test_content.py` (against the real repo root):
  - `test_repo_validates_clean`: `validate_repo(load_repo(ROOT))` has no errors.
  - `test_all_planned_controls_present`: the 52 control IDs in the table above all exist.
  - `test_every_domain_has_a_control`: each of the 16 domains has ≥1 control.
  - `test_nothing_seeded_verified`: no clause has `verification_status == "verified"`.
  - `test_sebi_clauses_scoped_to_activity`: every `SEBI-CSCRF-*` clause has `applies_to_activities == ("sebi-qualified-re",)`.
- [ ] **Step 2:** `pytest tests/test_content.py -v` → FAIL.
- [ ] **Step 3:** Write the content files.
- [ ] **Step 4:** `pytest -v` and `bccm validate` → PASS / exit 0.
- [ ] **Step 5:** Commit `content: seed SCB register and master control list (unverified)`.

---

### Task 4: Overlays and the scoping resolver

**Files:**
- Create: `src/bccm/resolver.py`, `overlays/bank-types/scb.yaml` (`id: scb`, empty add/modify/not_applicable — it is the baseline), `overlays/activities/sebi-qualified-re.yaml` (`id: sebi-qualified-re`, `kind: activity`, empty lists; content arrives in Plan 4), `tests/test_resolver.py`
- Modify: `src/bccm/cli.py` (add `resolve`)

**Interfaces:**
- Consumes: `Repo`, `Profile`, `Control`, `Clause`.
- Produces:
  - `ScopedControl(control: Control, clauses: tuple[Clause, ...], effective_from: str | None, has_unverified: bool)`
  - `ScopedControlSet(profile: Profile, current: tuple[ScopedControl, ...], upcoming: tuple[ScopedControl, ...], not_applicable: tuple[dict, ...], module_version: str, register_date: str)`
  - `class ResolveConflict(Exception)` with attributes `control_id`, `overlays: tuple[str, str]`
  - `resolve(repo: Repo, profile: Profile) -> ScopedControlSet`
  - CLI `bccm resolve PROFILE` prints counts (`current`, `upcoming`, `not_applicable`, `unverified`) and one line per control `ID  status  title`.

Algorithm (pins the choices the tests check):
1. Start with all baseline controls (everything under `controls/`). Controls whose only clauses are activity-scoped (e.g. `CTL-KMS-004`) stay in the baseline and drop out at rule 6 unless the profile has that activity.
2. Apply the bank-type overlay `overlays/bank-types/<bank_type>.yaml` (missing file → `KeyError` with message "no overlay for bank type <x>"), then each activity overlay in profile order.
3. `add` appends controls; `modify` sets fields; `not_applicable` removes the control and records `{control_id, reason, clause_ref, overlay}`.
4. Same control + same field set to different values by two overlays → `ResolveConflict`. `modify` of a control already removed by `not_applicable` (or the reverse) → `ResolveConflict`.
5. Keep a control only if `applies_when_flags` is empty or intersects `profile.workload_flags`.
6. A clause applies if not `superseded`, `bank_type` ∈ its bank types (or it lists `all`), and its activities list is empty or intersects `profile.activities`. Keep a control only if ≥1 of its clauses applies; `ScopedControl.clauses` holds only applicable clauses.
7. `effective_from` = control's own value if set, else the earliest non-null applicable clause `effective_from`, else `None`. Current if `None` or `≤ as_of_date`; otherwise upcoming.

- [ ] **Step 1: Write failing tests** using the mini repo extended in `tmp_path`:
  - `test_baseline_scb_profile_resolves_all_applicable`
  - `test_workload_flag_filters_controls` (payment_data control dropped when flag absent)
  - `test_effective_date_equal_to_as_of_is_current` and `test_future_effective_date_is_upcoming`
  - `test_activity_overlay_adds_control_and_activity_clause_applies` (profile with `activities: [sebi-qualified-re]`)
  - `test_sebi_clause_ignored_without_activity`
  - `test_not_applicable_recorded_with_reason`
  - `test_conflicting_modify_raises` (asserts both overlay IDs in `exc.overlays`)
  - `test_modify_after_not_applicable_raises`
  - `test_unknown_bank_type_overlay_raises`
  - `test_real_example_profile`: real repo + `scb-aws-payments.yaml` → `CTL-DL-001` current, `CTL-PRIV-002` upcoming, `CTL-KMS-004` absent (SEBI-only clause), `CTL-AUD-003` absent (no `critical_system`).
- [ ] **Step 2:** `pytest tests/test_resolver.py -v` → FAIL.
- [ ] **Step 3:** Implement the resolver and CLI command.
- [ ] **Step 4:** `pytest -v` → PASS.
- [ ] **Step 5:** Commit `feat: overlay resolver and scoping`.

---

### Task 5: Verification workflow, supersession and change-watch process

**Files:**
- Create: `src/bccm/verify.py`, `docs/change-watch.md`, `tests/test_verify.py`
- Modify: `src/bccm/cli.py` (add `verify-report`, `mark-verified`, `mark-superseded`), `README.md`

**Interfaces:**
- Consumes: `load_repo`, `validate_repo`.
- Produces:
  - `verify_report(repo: Repo) -> list[dict]` — one row per clause not `verified`: `{clause_id, source_id, title, status, section_ref, official_url, cited_by: [control ids]}`, sorted with the four core sources first (`RBI-OUT`, `RBI-ITG`, `RBI-PSD`, `CERTIN` — spec D8), then by clause ID.
  - `mark_verified(root: Path, clause_id: str, by: str, on: str, section_ref: str, official_url: str | None = None) -> None` — round-trip edit with `ruamel.yaml` (preserve comments and order); rejects a non-ISO `on` or empty `section_ref` with `ValueError` before writing; after writing, reloads and re-validates, restoring the original file if validation errors.
  - `mark_superseded(root: Path, clause_id: str, superseded_by: str) -> None` — same write discipline; `superseded_by` must exist.
  - CLI: `bccm verify-report [--csv PATH]`, `bccm mark-verified CLAUSE --by NAME --on DATE --section-ref REF [--url URL]`, `bccm mark-superseded CLAUSE --by NEW_CLAUSE`.

`docs/change-watch.md` states: owner role (content owner); sources checked at least monthly (RBI Master Directions and Notifications pages, SEBI circulars, CERT-In, MeitY, eGazette); steps identify → assess affected clauses/controls → update register (`mark-superseded`, new clauses `unverified`) → compliance-lead sign-off (`mark-verified`) → bump `register_date` and `__version__` → `CHANGELOG.md` entry listing regulatory changes. Copy these steps from spec §8.5.

- [ ] **Step 1: Write failing tests**:
  - `test_verify_report_orders_core_sources_first`
  - `test_mark_verified_sets_fields_and_validates`
  - `test_mark_verified_preserves_comments_and_order` (file with a comment line and a second clause: both byte-identical after the edit except the changed clause's fields)
  - `test_mark_verified_rejects_bad_date_without_writing` (`on="22/11/2026"` → `ValueError`, file unchanged)
  - `test_mark_superseded_requires_existing_target`
- [ ] **Step 2:** `pytest tests/test_verify.py -v` → FAIL.
- [ ] **Step 3:** Implement `verify.py`, CLI commands, `docs/change-watch.md`, README section "Verifying clauses".
- [ ] **Step 4:** `pytest -v` → PASS.
- [ ] **Step 5:** Commit `feat: clause verification and supersession workflow`.

---

### Task 6: Generated outputs — audit workbook, proposal section, offering description

**Files:**
- Create: `src/bccm/outputs/{__init__,workbook,proposal,offering}.py`, `bids/example/responses.yaml`, `tests/test_outputs.py`
- Modify: `src/bccm/cli.py` (add `workbook`, `proposal`, `offering`)

**Interfaces:**
- Consumes: `resolve`, `ScopedControlSet`, `Repo`.
- Produces:
  - `write_workbook(scoped: ScopedControlSet, repo: Repo, out: Path) -> None`
  - `write_proposal(scoped: ScopedControlSet, repo: Repo, out: Path, bid_dir: Path | None = None) -> None`
  - `write_offering(repo: Repo, out: Path) -> None`
  - CLI: `bccm workbook PROFILE -o OUT.xlsx`, `bccm proposal PROFILE -o OUT.docx [--bid bids/<id>]`, `bccm offering -o OUT.docx`.

**Workbook** sheets and columns:
- `Cover`: bank name, bank type, activities, clouds, as-of date, module version, register date, counts; the line "This workbook maps regulatory requirements to controls. It does not certify compliance."
- `Controls` (current): Control ID, Title, Domain, Severity, Automation, Frequency, Bank/ITSP/CSP responsibility, Clauses, Clause verification, Evidence required, Status (always `not_assessed` in this plan), Owner (blank), Evidence link (blank).
- `Upcoming`: same columns plus Effective from.
- `Clauses`: Clause ID, Source, Title, Section ref, Effective from, Verification status, Verified by, Verified on, Official URL.
- `Not applicable`: Control ID, Reason, Clause ref, Overlay.
- Any row with an unverified clause: "Clause verification" cell reads `UNVERIFIED` with a yellow fill (`FFFF00`).

**Proposal** (.docx): title "Regulatory compliance mapping — <bank name>"; module version and register date; a table per domain (Requirement clause ID + section ref + source title, Control, Responsibility split, How addressed). Rules:
- Only `verified` clauses appear. A control with no verified clauses is omitted; an appendix "Requirements pending verification" states only the **count** of omitted controls (no IDs, no clause text).
- "How addressed" = `bids/<id>/responses.yaml` override for that control ID if present, else `solution_response`.
- Upcoming controls go in a separate section "Obligations taking effect later" with their effective dates (verified clauses only).

**Offering** (.docx): what the module covers — counts of controls per domain and per automation level, the four clouds, deployment model "runs inside the bank's own cloud accounts; raw evidence never leaves the bank's environment; reports exported only in redacted form to systems in India", installation by the bank's team from signed releases, and the "does not certify compliance" line. Counts computed from `repo.controls`.

- [ ] **Step 1: Write failing tests** (read back with openpyxl / python-docx):
  - `test_workbook_has_expected_sheets_and_cover_metadata` (version + register date on Cover)
  - `test_workbook_marks_unverified_clauses_yellow`
  - `test_workbook_upcoming_sheet_contains_future_controls` (real repo, example profile → `CTL-PRIV-002` on `Upcoming`)
  - `test_proposal_excludes_unverified_entirely` (mini repo with all clauses unverified → no clause ID string anywhere in document text or tables; appendix count equals number of current controls)
  - `test_mixed_control_lists_only_verified_clauses` (control citing one verified + one unverified clause → appears, only the verified ID present in the document)
  - `test_bid_override_replaces_solution_response`
  - `test_no_output_claims_compliance` (none of the three outputs contain the phrases "is compliant" or "ensures compliance", case-insensitive)
  - `test_offering_counts_match_repo`
- [ ] **Step 2:** `pytest tests/test_outputs.py -v` → FAIL.
- [ ] **Step 3:** Implement the three generators and CLI commands.
- [ ] **Step 4:** `pytest -v` → PASS. Then run against the real repo and open the files to eyeball:

```bash
bccm workbook profiles/examples/scb-aws-payments.yaml -o out/wb.xlsx
```
```bash
bccm proposal profiles/examples/scb-aws-payments.yaml -o out/proposal.docx
```
Expected: workbook with all rows `UNVERIFIED`; proposal containing only the pending-verification appendix (nothing verified yet).
- [ ] **Step 5:** Commit `feat: audit workbook, proposal and offering outputs`.

---

### Task 7: CI and release hygiene

**Files:**
- Create: `.github/workflows/ci.yml`, `tests/test_cli.py`
- Modify: `README.md`, `CHANGELOG.md`

**Interfaces:**
- Consumes: all CLI commands.
- Produces: CI running `pip install -e '.[dev]'`, `pytest`, `bccm validate` on push and PR (Python 3.11 and 3.13).

- [ ] **Step 1: Write failing tests** in `tests/test_cli.py` with click's `CliRunner`: `test_validate_exit_codes` (0 on mini repo, 1 on broken copy), `test_resolve_prints_counts`, `test_verify_report_csv_written`.
- [ ] **Step 2:** `pytest tests/test_cli.py -v` → expected PASS (commands exist from earlier tasks); any failure is a bug in that command — fix it before continuing.
- [ ] **Step 3:** Write CI workflow; README quick-start (install, validate, resolve, workbook, proposal, verification); `CHANGELOG.md` entry `0.1.0 — 2026-11-22: initial SCB register and controls, all clauses unverified`.
- [ ] **Step 4:** `pytest -v` and `bccm validate` → PASS / exit 0.
- [ ] **Step 5:** Commit `chore: CI, README and changelog for 0.1.0`.
