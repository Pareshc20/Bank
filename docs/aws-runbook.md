# AWS runbook for the bank's cloud team

This runbook takes the bank's cloud team from a signed release to a first gap report, and then through
upgrades. The module reads the bank's AWS accounts and writes evidence. It does not change anything in
them. Details of each template are in `deploy/aws/README.md`.

Read these limits first.

- **Egress.** A NAT gateway (or equivalent egress, such as VPC endpoints for every API the checks call) is
  required. The checks call `us-east-1` (global services) and every enabled region, not only the Indian
  ones, so the task's subnets must reach those endpoints. Without egress the checks record `error`, never
  `pass`.
- **Indian regions.** The templates refuse any region other than `ap-south-1` (Mumbai) and `ap-south-2`
  (Hyderabad). Deploy the compliance stack in one of them.
- **Redaction.** Consultants receive redacted outputs only. Raw evidence stays in the bank's evidence bucket.
- **Bank types.** Only the scheduled commercial bank (SCB) baseline ships. A bank type other than scheduled
  commercial bank is assessed against the SCB baseline, which is provisional for that bank.
- **Permissions fixture.** The SecurityAudit snapshot used in the tests
  (`tests/fixtures/aws/security-audit-actions.json`) is an unverified copy from a third-party mirror. Re-check
  it against AWS before relying on the member role's coverage (see step 4).
- **Container image.** The Dockerfile has not been built in CI. Build it yourself in step 2 and run it once
  (step 7) before trusting a schedule.
- **Clauses.** Every clause ships `unverified` until counsel verifies it. Outputs show a status and a
  verification state. They are not a certification.

## 1. Verify the release signature

Do this before building anything. The vendor sends the release directory (`bccm-<version>.tar.gz`,
`SHA256SUMS`, `SHA256SUMS.sig`, `RELEASE_NOTES.md`) and, separately, its public key. Get the public key
through a different channel from the release (for example, by call-back to the vendor).

```sh
bccm release verify ./bccm-release --pubkey ./vendor-release.pub
```

It prints `release verified` or exits 1. Do not continue on a failure. Then unpack the archive:

```sh
tar -xzf ./bccm-release/bccm-0.2.0.tar.gz
```

## 2. Build and push the image

Work from the unpacked directory. The compliance stack (step 3) creates the ECR repository, so deploy it first
with a placeholder or the first image digest, then push and update `ImageUri`.

```sh
docker build -t bccm .
docker tag bccm <RepositoryUri>:0.2.0
docker push <RepositoryUri>:0.2.0
```

The repository has immutable tags. Reference the image by digest in `ImageUri`
(`<RepositoryUri>@sha256:<digest>`). The Dockerfile has not been built in CI, so treat the first build as
untested and fix any build problem before the first run.

## 3. Deploy the compliance account stack

In the bank's dedicated compliance account, in `ap-south-1` or `ap-south-2`. Use private subnets with a NAT
gateway (see the limits above).

```sh
aws cloudformation deploy --region ap-south-1 --stack-name bccm \
  --template-file deploy/aws/compliance-account.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides EvidenceRetentionDays=2555 ImageUri=<repo-uri>@sha256:<digest> \
    OrgId=o-xxxxxxxxxx ProfileS3Key=config/profile.yaml \
    BreakGlassRoleArn=arn:aws:iam::<compliance-account>:role/<break-glass> \
    VpcId=vpc-xxxxxxxx SubnetIds=subnet-xxxxxxxx,subnet-yyyyyyyy
```

The evidence bucket uses Object Lock in COMPLIANCE mode, so the retention you choose cannot be shortened
later. Choose it with the bank's records policy.

## 4. Deploy the member role to the in-scope accounts

Deploy `deploy/aws/member-readonly-role.yaml` as a CloudFormation StackSet to every account in the profile's
`in_scope_accounts`, in `ap-south-1`. Set `ComplianceTaskRoleArn` to the `TaskRoleArn` output of step 3 and
use `CAPABILITY_NAMED_IAM`.

The role grants read actions only (the AWS managed policy `SecurityAudit` plus a short inline list) and
explicitly denies data-plane reads such as `s3:GetObject` and `secretsmanager:GetSecretValue`. Before you
approve it, compare SecurityAudit with the copy in our tests:

```sh
aws iam get-policy-version --policy-arn arn:aws:iam::aws:policy/SecurityAudit --version-id v95
```

If the current version differs, tell the vendor. The test fixture is an unverified copy and needs a re-check.

## 5. Upload the engagement profile

The profile lists the in-scope accounts, regions, clouds, bank type and activities. Check it first with
`bccm resolve`, then upload it to the bucket key you passed as `ProfileS3Key`.

```sh
bccm resolve profiles/examples/scb-aws-payments.yaml
aws s3 cp profile.yaml s3://<evidence-bucket>/config/profile.yaml
```

## 6. Optional baseline stacks

`deploy/aws/baseline-optional/` holds Config, Security Hub (CIS v1.2.0), GuardDuty and an organisation trail.
These change the bank's environment and add recurring cost. They are not part of the runtime. Deploy them
only under the bank's own change approval. Without the services they read, the related checks report
`not_assessed` or `error`.

## 7. Run once manually

Run the scheduled task once from the ECS console (or `aws ecs run-task`) before relying on the schedule, so
that problems with the image, egress or roles show up while you are watching. The task:

1. downloads the profile;
2. runs `bccm collect aws`, which writes raw evidence to the bucket;
3. writes the redacted gap report and GRC export;
4. uploads them to `s3://<evidence-bucket>/reports/<IST date>/`.

To run the same steps by hand from a machine with access to the bucket and the redaction key
(`BCCM_REDACTION_KEY`, hex, at least 32 bytes):

```sh
bccm collect aws profile.yaml --store s3://<evidence-bucket>/evidence
```

Collection never changes the accounts. If a region or policy fails (for example access denied, or a region
that is not opted in), that policy and region record `error`, collection continues, and the control never
shows `pass`.

Evidence that cannot be collected automatically (policies, attestations, screenshots) is added with a
manifest. The import rejects the whole manifest if any row is bad, and writes nothing:

```sh
bccm evidence template profile.yaml -o manifest.csv
bccm evidence import profile.yaml manifest.csv --store s3://<evidence-bucket>/evidence --base-dir ./evidence-files
```

## 8. Read the gap report

The task writes `gap-report-redacted.xlsx` under `reports/<IST date>/`. To produce a fresh one yourself:

```sh
bccm gap-report profile.yaml --store s3://<evidence-bucket>/evidence -o gap-report.xlsx
```

Statuses are exactly `pass`, `fail`, `error`, `attested`, `incomplete`, `stale` and `not_assessed`. Read them
like this:

- `pass` and `fail` come from an automated check, with the raw artefact stored and hashed.
- `error` means the check could not run. Fix the cause (permissions, region, egress) and run again. An
  `error` is never a pass.
- `attested` is a person's statement, not a check. `stale` means the evidence is older than its freshness
  window. `incomplete` means some of the evidence a control needs is missing.
- `not_assessed` means nothing has been collected for the control.

The newest run for each check wins, so a later `pass` replaces an earlier `fail` and the other way round.
The evidence index lists every item with its hash:

```sh
bccm evidence-index profile.yaml --store s3://<evidence-bucket>/evidence -o evidence-index.xlsx
```

## 9. Give consultants redacted outputs only

Consultants receive redacted outputs only. Never send raw evidence, the evidence bucket, or the redaction key.
Every output command takes `--redacted`. In redacted outputs, account IDs, ARNs, `s3://` URIs, raw artefact
paths and resource IDs are replaced by tokens (`acct-…`, `res-…`), also inside free text. The same value
gives the same token, so findings can be followed without exposing the value. Generating a redacted output
without `BCCM_REDACTION_KEY` exits 1.

```sh
bccm gap-report profile.yaml --store s3://<evidence-bucket>/evidence -o gap-report-redacted.xlsx --redacted
bccm grc-export profile.yaml --store s3://<evidence-bucket>/evidence -o grc-export-redacted --redacted
bccm workbook profile.yaml --store s3://<evidence-bucket>/evidence -o workbook-redacted.xlsx --redacted
```

The redacted `evidence.jsonl` in the GRC export can be imported into the Compliance Posture Portal
(`portal/`, Scan import page). The portal runs in the browser and sends nothing anywhere.

## 10. Upgrade

1. Verify the new release signature (step 1).
2. Build the new image, push it, and note the digest (step 2).
3. Redeploy `compliance-account.yaml` with the new template and the new `ImageUri`, keeping every other
   parameter. Redeploy `member-readonly-role.yaml` only if the release notes say the role changed.
4. Run once manually (step 7).

Evidence is untouched by an upgrade: the bucket and its key are retained, locked object versions stay, and
the new version reads the earlier evidence. Keep the redaction secret as it is, because a new key changes
every token and earlier reports would no longer match.
