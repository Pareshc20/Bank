# Bank Cloud Compliance Module — Design

**Date:** 2026-11-22
**Status:** Draft for approval
**Owner:** IT services company (module author and maintainer)

---

## 1. Intent and the why

Our company provides IT services to Indian banks that are adopting the hyperscalers: AWS, Microsoft Azure, Oracle Cloud Infrastructure (OCI) and Google Cloud. These banks have to meet RBI, SEBI and other Indian legal requirements for that adoption, and they have to prove it to internal auditors, IS auditors and RBI inspectors. At present, gathering that proof is mostly manual.

We want **one reusable compliance module** that supports three situations:

1. **Live client audit:** show quickly and reproducibly where the bank stands, with evidence for each control.
2. **Proposal:** include a credible, clause-referenced section on how our solution meets each regulatory requirement.
3. **Packaged offering:** a product we can deploy at each bank for continuous compliance monitoring.

The module must **follow RBI, SEBI and other applicable Indian law strictly**. Every requirement in it must trace back to an official, current source.

The bank stays accountable to its regulators and cannot transfer that accountability to us. Our obligations reach us through contract terms, including audit rights that RBI and the bank hold over us and over our subcontractors, which includes the hyperscaler. The module therefore **produces trustworthy evidence and gap reports. It does not certify compliance.**

## 2. Decisions made with the user

| # | Decision | Choice |
|---|----------|--------|
| D1 | Overall shape | **Knowledge pack first, then automation built on it** (Option 3). |
| D2 | Bank-type scope | **Scheduled Commercial Banks (SCBs) as the baseline.** The module must let us add any other Indian bank type (SFB, Payments Bank, UCB, LAB, RRB, etc.) as an overlay. |
| D3 | Where automation runs | **Inside each bank's own cloud tenancies** (Option 1). Evidence stays in the bank's environment, and our consultants get read-only access. Designed so a central platform could be added later, but not built in v1. |
| D4 | Check technology | **Hybrid** (Option 3): Cloud Custodian (Apache-2.0) as the common check engine across all four clouds, plus ingestion of each cloud's native compliance findings. All results are normalised into one evidence record tagged with a master control ID. |
| D5 | What may leave the bank's tenancy | **Raw evidence never leaves.** Consultants may download **redacted reports** (account and resource IDs masked, no raw configuration artefacts) to our company systems **in India**. |
| D6 | Who installs and upgrades | **The bank's cloud team installs and upgrades** from versioned release packages that we publish, with our guidance. Our staff hold no deploy or upgrade rights. A managed service run by us is a separate, optional offering under full outsourcing terms and is out of scope for v1. |
| D7 | Native compliance services | **Read only what the bank already has switched on.** Cloud Custodian covers the rest. A separate, **optional "baseline setup" pack** (IaC) is provided for the bank to run under its own change approval. |
| D8 | Clause verification | **Our internal compliance lead** signs off clauses. **External counsel reviews the four core sources first:** RBI outsourcing directions, RBI IT governance MD, RBI payment-data storage, CERT-In directions. |
| D9 | First target | If a live audit or bid is in view, **knowledge-pack outputs come first** (workbook, proposal section). Automation starts with **the target bank's main cloud**, or **AWS** if there is no specific target. |

## 3. Goals, non-goals, anti-goals

### Goals
- G1. A **regulation register** listing every applicable clause, with circular number, date, effective date, applicability, a link to the official text, and its verification status.
- G2. A **master control list** in which each control maps to one or more clauses, is split into bank, our company and CSP responsibility, and is tagged *automatable*, *partly automatable* or *manual*.
- G3. **Per-cloud evidence mappings** for AWS, Azure, OCI and GCP, covering the native services, the configuration to check, and the artefact that proves it.
- G4. **Bank-type overlays** and **activity overlays** (e.g. SEBI-regulated businesses), so the control set for any bank is produced from a simple applicability profile.
- G5. **Automated checks** for every automatable control on every cloud, running in the bank's tenancy and producing dated, tamper-evident evidence.
- G6. **Generated outputs** from the same source: audit-readiness workbook, gap report, RBI inspection evidence-pack index, proposal compliance-mapping section, and offering description.
- G7. A **change-watch process** so new or amended circulars are picked up and reflected in a versioned release.

### Non-goals (v1)
- Legal advice, or replacing the bank's compliance or legal sign-off.
- A central multi-bank platform run by us.
- **Automatic remediation.** Checks are strictly read-only. No Cloud Custodian action may change a bank resource.
- On-premises or non-hyperscaler infrastructure.
- Full content for bank types other than SCB. v1 ships the overlay mechanism and the SCB baseline only.
- Replacing the bank's GRC tool. The module exports to it instead.

### Anti-goals (failure even if it "works")
- Any requirement in the module that cannot be traced to an official RBI, SEBI, CERT-In, MeitY or Gazette text.
- An automated "pass" that an auditor cannot reproduce from the stored evidence.
- Any bank data, configuration data or evidence leaving the bank's tenancy or leaving India.
- The module or its outputs claiming that the bank "is compliant". Outputs state what was checked, when, with what result and what evidence.
- Stale content: a release that cites a superseded circular without flagging it.

## 4. Constraints

- **Source of truth:** only primary sources count: rbi.org.in, sebi.gov.in, cert-in.org.in, meity.gov.in, egazette.gov.in. Secondary sources (law firms, blogs, CSP compliance pages) may be used to *find* clauses, never to *state* them.
- **Verification:** every clause carries `verification_status` (`unverified` / `verified` / `superseded`), `verified_by` and `verified_on`. Outputs must show unverified clauses visibly. Only clauses verified by our compliance or legal reviewer may appear in proposal outputs.
- **Data residency:** checks, evidence storage and report generation all run in the bank's tenancy, in Indian regions.
- **Access:** deployment uses read-only roles. Our consultants see results only, not raw bank data. Redacted report exports (D5) are the only thing that leaves the tenancy; the redaction rules are part of the generators and are tested.
- **Bank-operated:** everything in the tenancy is installed, scheduled and upgraded by the bank's team (D6). Release packages must therefore be self-contained, signed, documented, and installable without our staff having access.
- **Licensing:** components must be open-source with permissive licences (Apache-2.0, MIT, BSD), so the offering can be deployed per bank without licence entanglement. Cloud-native services are billed to the bank's own account.
- **Effective dates:** some obligations phase in (e.g. DPDP Rules around May 2027, contract updates under the 2025 outsourcing directions). Controls carry `effective_from` so reports can show current-vs-upcoming obligations.

## 5. Approaches considered

### Overall shape (D1)
| Option | Trade-off | Outcome |
|---|---|---|
| Knowledge pack only (control matrix, checklists) | Fast and useful immediately, but no automation | Rejected as the end state |
| Automation tool only | Delivers automation, but has no regulation-grounded spec to build against, and it's a large build | Rejected |
| **Knowledge pack first, then automation built on it** | The hard regulatory work is useful on day one, and the automation gets an exact spec | **Chosen** |

### Where automation runs (D3)
| Option | Trade-off | Outcome |
|---|---|---|
| **Inside the bank's tenancy** | Easiest for banks to approve, no new outsourcing arrangement, but one deployment per bank | **Chosen for v1** |
| Central platform run by us (Indian region) | Easier to sell as a product, but becomes material IT outsourcing at every bank, with RBI audit rights over us and longer approvals | Deferred |

### Check technology (D4)
| Option | Trade-off | Outcome |
|---|---|---|
| Native tools per cloud (AWS Config, Azure Policy, GCP Org Policy/SCC, OCI Cloud Guard) | Trusted and free, but every control is written four times; existing built-in RBI packs are based on the RBI 2016 framework | Rejected as the only approach |
| Single open-source engine (Cloud Custodian) | One rule format and one evidence format, but coverage varies by cloud (OCI is a separate plugin, `c7n-oci`) | Rejected as the only approach |
| **Hybrid:** Cloud Custodian for uniform checks, plus native findings ingested, normalised to one evidence schema | One consistent gap report, gaps filled by native data, slightly more integration work | **Chosen** |

## 6. Regulatory scope (starting register)

The builder's **first task** is to verify each item below against the primary text and record exact clause references. Dates marked † come from secondary sources and must be confirmed.

### 6.1 RBI (baseline: Scheduled Commercial Banks)
| Source | Why it matters | Notes |
|---|---|---|
| RBI (Commercial Banks – Managing Risks in Outsourcing) Directions, 2025 (issued 28 Nov 2025†, part of RBI's consolidation of directions) | Core rules for IT/cloud outsourcing: board-approved policy, materiality, due diligence, contract terms, audit rights for RBI and the bank, subcontracting, concentration risk, data lifecycle, cloud IAM, exit | Replaces the April 2023 Master Direction on Outsourcing of IT Services for commercial banks. Existing contracts to comply at renewal or by 10 Apr 2026†. Parallel directions exist for SFBs, PBs, UCBs and LABs, which feed the future overlays. |
| RBI Master Direction – IT Governance, Risk, Controls and Assurance Practices, 2023 (in force since 1 Apr 2024) | IT Strategy Committee, Head of IT, IT/IS risk, access control, logging, change management, BCP/DR, vendor management, IS audit | One secondary source says it was still not withdrawn as of Oct 2026†. Confirm it hasn't been consolidated or replaced. |
| RBI Cyber Security Framework in Banks (2016) and later cyber circulars | Cyber security policy, C-SOC, incident reporting to RBI, baseline controls | Check which parts the 2023 IT MD subsumed. |
| RBI – Storage of Payment System Data (6 Apr 2018) and FAQs | Payment system data stored only in India | Directly drives region-restriction checks |
| RBI (Commercial Banks – Digital Banking Channels Authorisation) Directions, 2025† | Controls and audit for digital channels hosted on cloud | Confirm relevance per workload |
| RBI (Commercial Banks – Governance) Directions, 2025† | Board/committee oversight referenced by IT controls | Confirm relevance |

### 6.2 SEBI (activity overlay: applies only where the bank or its subsidiary is a SEBI-regulated entity, e.g. depository participant, broker, custodian, banker to an issue)
| Source | Why it matters | Notes |
|---|---|---|
| SEBI Cybersecurity and Cyber Resilience Framework (CSCRF), Aug 2024 | Cyber controls graded by RE category | Clarifications in Apr 2025, timeline extension in Jun 2025, technical clarifications in Aug 2025 (CIR/2025/119)†. Check for 2026 changes. |
| SEBI Framework for Adoption of Cloud Services (Mar 2023), now an annex of CSCRF; Cloud FAQs (Jun 2025)† | Cloud-specific rules: CSP selection, data localisation, dedicated HSM for MIIs and Qualified REs†, RE remains responsible for vendors | |

### 6.3 Other Indian law and directions
| Source | Why it matters | Notes |
|---|---|---|
| CERT-In Directions under s.70B(6) IT Act (28 Apr 2022) and FAQs | Report incidents within 6 hours, keep logs for 180 days within India, synchronise time with NIC/NPL NTP | Drives logging, retention and NTP checks |
| Information Technology Act, 2000 and rules (incl. s.43A / CII notifications where applicable) | Baseline legal obligations; some bank systems may be notified as Critical Information Infrastructure | Confirm per bank |
| Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025 (notified 13–14 Nov 2025†) | Notice, consent, security safeguards, breach notification, processor contracts, Significant Data Fiduciary duties (DPIA, audit) | Most obligations effective around 13 May 2027†. Banks are likely SDFs. Model with `effective_from`. |

## 7. Key requirement areas (starting control domains)

These answer "what can be automated". The builder expands each domain into individual controls with clause references after verification (section 6).

| # | Domain | Example controls | Automation |
|---|---|---|---|
| 1 | Governance and approval | Board-approved IT outsourcing/cloud policy; materiality assessment; IT Strategy Committee oversight; risk assessment before cloud adoption | Manual (uploaded evidence) |
| 2 | CSP due diligence | CSP certifications (ISO 27001/27017/27018, SOC 1/2, PCI DSS); financial and operational assessment | Partly (pull CSP attestation reports from AWS Artifact, Azure Service Trust Portal, GCP Compliance Reports Manager, OCI compliance docs) |
| 3 | Contract terms | Audit and access rights for the bank and RBI; subcontracting; data ownership; breach notification; data localisation; exit/termination; governing law | Manual (clause checklist) |
| 4 | Data localisation | Payment system data and in-scope data only in Indian regions, including backups, replicas, logs, and DR | **Automatable:** region guardrails (AWS SCPs, Azure Allowed Locations, GCP resource-location constraint, OCI region subscriptions) and inventory of resources by region |
| 5 | Identity and access | MFA, least privilege, privileged access management, root/break-glass control, periodic access reviews, joiner/mover/leaver | Mostly automatable (reviews themselves are manual evidence) |
| 6 | Encryption and keys | Encryption at rest and in transit; customer-managed keys; key rotation; HSM where required (SEBI overlay) | Automatable |
| 7 | Logging and monitoring | Audit logs on in all accounts/regions; immutable storage; ≥180-day retention in India; time synchronisation; SOC integration | Mostly automatable (NTP source partly) |
| 8 | Incident management and reporting | Detection and alerting; reporting to RBI, CERT-In (6 h) and SEBI where applicable; DPDP breach notification | Partly (alerting config automatable; reporting records manual) |
| 9 | Vulnerability and configuration | CIS benchmarks; patching; VAPT; secure baselines | Automatable (VAPT reports manual) |
| 10 | Network security | Segmentation; no unintended public exposure; private endpoints; WAF/DDoS protection | Automatable |
| 11 | BCP / DR | DR in India; backup configuration; RTO/RPO; DR drills | Partly (backup/DR config automatable; drills manual) |
| 12 | Exit and portability | Documented and tested exit plan; data return and deletion | Manual |
| 13 | Concentration and subcontracting risk | Assessment of reliance on a single CSP; CSP subcontractor visibility | Manual |
| 14 | Data lifecycle | Classification, retention, secure deletion | Partly (data discovery via Macie, Purview, Cloud DLP, OCI Data Safe) |
| 15 | Privacy (DPDP) | Notice and consent records; processor contracts; DPIA and audit for SDFs | Mostly manual; effective dates apply |
| 16 | Audit and assurance | IS audit; RBI inspection access; evidence-pack readiness | Manual (the module produces the pack) |

## 8. Design

### 8.1 Repository layout (one git repo per module release)

```
registers/
  regulations/            # one YAML per source document; clauses inside
controls/                 # master control list, one YAML per control
overlays/
  bank-types/
    scb.yaml              # baseline (v1)
    <sfb|pb|ucb|lab|rrb>.yaml   # added later: add / modify / not-applicable
  activities/
    sebi-<re-category>.yaml     # SEBI overlays by RE category
mappings/
  aws/ azure/ gcp/ oci/   # per control: native services, config, evidence artefact, check IDs
checks/
  custodian/aws/ azure/ gcp/ oci/   # Cloud Custodian policies, read-only
collectors/
  aws/ azure/ gcp/ oci/   # native-findings ingestion (Config, Policy, SCC, Cloud Guard)
deploy/
  aws/ azure/ gcp/ oci/   # IaC for in-tenancy deployment
generators/               # workbook, gap report, evidence-pack index, proposal section
schemas/                  # JSON Schemas for every YAML type and the evidence record
profiles/examples/        # sample engagement profiles
CHANGELOG.md              # regulatory and content changes per release
```

### 8.2 Data model

**Clause** (inside a regulation file)
`id`, `source_id`, `title`, `circular_no`, `issue_date`, `effective_from`, `superseded_by`, `section_ref`, `official_url`, `summary` (our words, not legal text), `applies_to` (bank types, activities), `verification_status`, `verified_by`, `verified_on`.

**Control**
`id` (stable, e.g. `CTL-DL-001`), `title`, `objective`, `domain`, `clauses[]`, `responsibility` {bank, itsp, csp: R/A/C/I}, `automation` (`automatable` / `partial` / `manual`), `frequency`, `effective_from`, `evidence_required[]`, `last_reviewed`.

**Overlay**
`bank_type` or `activity`, plus a list of `add` (new controls or clauses), `modify` (field changes to baseline controls) and `not_applicable` (control IDs with reason and clause reference).

**Cloud mapping** (control × cloud)
`control_id`, `cloud`, `native_services[]`, `custodian_policies[]`, `native_collectors[]`, `manual_evidence[]`, `coverage` (`full` / `partial` / `none`) with a note.

**Engagement profile** (input per bank)
`bank_type`, `activities[]` (SEBI RE categories, if any), `clouds[]`, `accounts/subscriptions/projects/compartments`, `workload_flags` (e.g. `payment_data`, `personal_data`, `critical_system`), `as_of_date`.
→ The resolver produces the **scoped control set**: baseline + bank-type overlay + activity overlays, filtered by clouds, workload flags and `effective_from ≤ as_of_date` (upcoming obligations listed separately).

**Evidence record** (normalised output of every check, collector or manual upload)
`control_id`, `cloud`, `account`, `region`, `resource_id`, `result` (`pass` / `fail` / `not_applicable` / `error` / `manual_attested` / `not_assessed`), `checked_at` (UTC + IST), `collector` (name + version), `module_version`, `policy_id`, `raw_artefact_uri`, `raw_artefact_sha256`, `attested_by` (for manual).

**Additional fields (author's calls, see section 11)**
- Control: `severity` (`high` / `medium` / `low`) with `severity_rationale`, proposed by the builder and approved by the compliance lead. Drives gap-report ranking.
- Control: `solution_response` — reusable text describing how our module/services address the control, used by the proposal generator. Per-bid overrides live in a separate `bids/<bid-id>/responses.yaml`, never in the master list.
- Engagement profile: `in_scope_accounts[]` — accounts/subscriptions/projects/compartments the bank designates as holding in-scope data (e.g. payment system data). Resources may additionally carry an optional tag to narrow scope.
- Register: `localisation_exceptions` — a list of global or non-regional services (e.g. IAM / Entra ID, DNS, CDN edges, CSP support telemetry) with the legal position on each, signed off by external counsel.

### 8.3 Automation runtime (inside the bank's tenancy)
- Per cloud, IaC deploys: a **read-only** identity (no write permissions beyond the evidence store), a scheduled job running Cloud Custodian policies in report-only mode, native-findings collectors, and an **evidence store** in an Indian region with object lock / immutability and retention set by the bank.
- Cloud Custodian policies must have **no `actions`** that modify resources. This is enforced by a lint check in CI.
- Each run writes raw outputs and normalised evidence records, with SHA-256 hashes, so any result can be reproduced and verified.
- The report generator runs in the tenancy and reads only the evidence store.
- Our consultants get read access to reports and evidence records only, and may export **redacted** reports (D5).
- **Native services (D7):** collectors read only native services already enabled. If one is off, the affected controls fall back to Cloud Custodian checks or are reported `not_assessed` with the reason. The optional baseline setup pack lives in `deploy/<cloud>/baseline-optional/` and is clearly separate from the read-only runtime.
- **Reproducibility of native findings:** a native finding can close a control only if the raw finding **and** the underlying resource configuration snapshot (e.g. AWS Config item, Azure Resource Graph record) are stored and hashed. Otherwise it is stored as supporting evidence and does not set `pass` on its own.
- **Data localisation checks:** every resource in `in_scope_accounts` outside an Indian region fails, unless it is a service on the signed-off `localisation_exceptions` list (reported separately as "exception — legal position on file").
- **Manual evidence (v1):** bank staff fill an evidence manifest (spreadsheet template: control ID, document, owner, date, attester) and run an import command that copies the documents into the immutable evidence store, hashes them and writes `manual_attested` records. No upload portal in v1.
- **Releases (D6):** each release is a signed, versioned package (content + checks + IaC + generators) with release notes listing regulatory changes. The bank installs and upgrades it; an upgrade never deletes past evidence.

### 8.4 Outputs (all generated from the same data)
1. **Audit-readiness workbook** (.xlsx): scoped controls, clause references, owner, status, evidence links, gaps.
2. **Gap report**: failing and missing controls ranked by regulatory severity, with upcoming obligations listed separately.
3. **RBI inspection evidence-pack index**: per clause, which evidence exists and where.
4. **Proposal compliance-mapping section** (.docx): per clause, how the proposed solution addresses it, with responsibility split. Uses **verified clauses only**.
5. **Offering description**: what the module checks, how it is deployed, and the data-residency guarantee.
6. **Generic GRC export** (CSV and JSON of controls, clauses and evidence records), so the bank can load results into its own GRC tool. Connectors for specific GRC products are deferred.

Outputs 1–3 come in two forms: **full** (stays in the tenancy) and **redacted** (may be exported to our systems in India, D5).

### 8.5 Change watch
- A named content owner in our company (role, not tool) checks the RBI Master Directions and Notifications pages, SEBI circulars, CERT-In and MeitY **at least monthly**, and on any major announcement.
- Each change goes through: identify → assess affected clauses and controls → update the register (mark old clauses `superseded`) → compliance/legal review → release with a CHANGELOG entry.
- Every output shows the module version and register date.

## 9. Build order
1. Verify the regulation register for the SCB baseline (section 6). External counsel reviews the four core sources first (D8); the compliance lead signs off the rest. Also settle the `localisation_exceptions` legal positions.
2. Build the master control list and SCB baseline, including severity and solution responses; first outputs: audit workbook and proposal section. **Useful at this point without any automation.**
3. Per-cloud mappings; mark automation level per control per cloud.
4. Evidence schema, manual-evidence import, Cloud Custodian checks and native collectors, starting with the first target cloud (D9; AWS by default), then the others one at a time; in-tenancy deployment IaC and signed release packaging.
5. Gap report and evidence-pack generators on top of real evidence.
6. SEBI activity overlay.
7. Change-watch process running; first overlay for an additional bank type when needed.

## 10. Left to the builder
- Programming language and libraries for the resolver, generators and collectors (Python is a natural fit alongside Cloud Custodian).
- Exact IaC tool per cloud (e.g. Terraform, or each cloud's native IaC).
- Scheduling mechanism per cloud.
- Workbook and document templates and styling.
- Control ID scheme details beyond "stable and domain-prefixed".
- Confirming Cloud Custodian coverage per cloud (especially OCI via `c7n-oci`) and choosing native collectors where coverage is thin.
- Exact redaction rules (which fields are masked and how), as long as no raw artefact, account ID or resource ID leaves the tenancy unmasked.
- Signing mechanism for release packages.

## 11. Author's calls (made without asking; check these)
- **Native findings and reproducibility:** native verdicts close a control only with the raw finding plus a config snapshot stored and hashed; otherwise supporting evidence only.
- **Severity:** a `severity` field on each control, proposed by the builder, approved by the compliance lead.
- **Manual evidence:** spreadsheet manifest plus import command in v1; no upload portal.
- **Proposal content:** reusable `solution_response` per control, with per-bid overrides kept outside the master list.
- **GRC export:** generic CSV/JSON in v1; product-specific connectors deferred.
- **Data localisation scope:** the bank designates in-scope accounts; resources outside India in those accounts fail unless on a counsel-approved exceptions list for global services.
- **Foreign banks' Indian branches and their subsidiaries:** excluded from the v1 SCB baseline, because their cloud estates are often run globally by the parent. They can be added later as their own overlay with a different deployment pattern.
- **Regional Rural Banks:** not covered by the SCB baseline; added later as an overlay.
