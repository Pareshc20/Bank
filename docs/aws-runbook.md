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
- **Container image.** The Dockerfile has not been built in CI. Build it yourself in step 3 and run it once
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

## 2. Deploy the compliance account stack

`ImageUri` has no default and the ECR repository is created by this same stack, so the real image does not
exist yet. The order is: deploy with a placeholder `ImageUri`, push the real image (step 3), then update the
stack with the same parameters plus the real digest URI (step 3). The schedule is created enabled, so any
scheduled run before the update fails because the placeholder image cannot be pulled. The failure changes
nothing in the accounts. To avoid noise, set `ScheduleExpression` to a time after you expect to finish, or
do steps 2 and 3 in one sitting.

In the bank's dedicated compliance account, in `ap-south-1` or `ap-south-2`. Use private subnets with a NAT
gateway (see the limits above).

```sh
aws cloudformation deploy --region ap-south-1 --stack-name bccm \
  --template-file deploy/aws/compliance-account.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides EvidenceRetentionDays=2555 ImageUri=placeholder.invalid/bccm:pending \
    OrgId=o-xxxxxxxxxx ProfileS3Key=config/profile.yaml \
    BreakGlassRoleArn=arn:aws:iam::<compliance-account>:role/<break-glass> \
    VpcId=vpc-xxxxxxxx SubnetIds=subnet-xxxxxxxx,subnet-yyyyyyyy
```

The evidence bucket uses Object Lock in COMPLIANCE mode, so the retention you choose cannot be shortened
later. Choose it with the bank's records policy.

## 3. Build, push and set the real image

Work from the unpacked release directory. Read the `RepositoryUri` output of the stack
(`<account>.dkr.ecr.<region>.amazonaws.com/<repo>`), log in to that registry, then build and push.

```sh
aws cloudformation describe-stacks --region ap-south-1 --stack-name bccm \
  --query "Stacks[0].Outputs[?OutputKey=='RepositoryUri'].OutputValue" --output text
aws ecr get-login-password --region ap-south-1 | docker login --username AWS --password-stdin <account>.dkr.ecr.ap-south-1.amazonaws.com
docker build -t bccm .
docker tag bccm <RepositoryUri>:0.2.0
docker push <RepositoryUri>:0.2.0
```

The repository has immutable tags. Take the digest from the push output (or
`aws ecr describe-images`) and update the stack with the same parameters as step 2, changing only
`ImageUri` to `<RepositoryUri>@sha256:<digest>`:

```sh
aws cloudformation deploy --region ap-south-1 --stack-name bccm \
  --template-file deploy/aws/compliance-account.yaml --capabilities CAPABILITY_IAM \
  --parameter-overrides EvidenceRetentionDays=2555 ImageUri=<RepositoryUri>@sha256:<digest> \
    OrgId=o-xxxxxxxxxx ProfileS3Key=config/profile.yaml \
    BreakGlassRoleArn=arn:aws:iam::<compliance-account>:role/<break-glass> \
    VpcId=vpc-xxxxxxxx SubnetIds=subnet-xxxxxxxx,subnet-yyyyyyyy
```

The Dockerfile has not been built in CI, so treat the first build as untested and fix any build problem
before the first run.

## 4. Deploy the member role to the in-scope accounts

Deploy `deploy/aws/member-readonly-role.yaml` as a CloudFormation StackSet to every account in the profile's
`in_scope_accounts`, in `ap-south-1`. Set `ComplianceTaskRoleArn` to the `TaskRoleArn` output of step 2 and
use `CAPABILITY_NAMED_IAM`.

The role grants read actions only (the AWS managed policy `SecurityAudit` plus a short inline list) and
explicitly denies data-plane reads such as `s3:GetObject*`, `secretsmanager:GetSecretValue`,
`logs:GetLogEvents`, `sqs:ReceiveMessage` and `lambda:GetFunction` (the full list is in
`deploy/aws/README.md`). Before you
approve it, compare SecurityAudit with the copy in our tests:

```sh
aws iam get-policy-version --policy-arn arn:aws:iam::aws:policy/SecurityAudit --version-id v95
```

If the current version differs, tell the vendor. The test fixture is an unverified copy and needs a re-check.

## 5. Upload the engagement profile

Copy the sample profile to `profile.yaml` and replace its placeholder account IDs (`111111111111`) with the
bank's real in-scope accounts. The profile lists the in-scope accounts, regions, clouds, bank type and
activities. Check that same file with `bccm resolve`, then upload it to the bucket key you passed as
`ProfileS3Key`.

```sh
cp profiles/examples/scb-aws-payments.yaml profile.yaml   # then edit the accounts
bccm resolve profile.yaml
aws s3 cp profile.yaml s3://<evidence-bucket>/config/profile.yaml
```

## 6. Optional baseline stacks

`deploy/aws/baseline-optional/` holds Config, Security Hub (CIS v1.2.0), GuardDuty and an organisation trail.
These change the bank's environment and add recurring cost. They are not part of the runtime. Deploy them
only under the bank's own change approval. Without the services they read, the related checks report
`not_assessed` or `error`.

## 7. Run once manually

Run the scheduled task once before relying on the schedule, so
that problems with the image, egress or roles show up while you are watching. Use the ECS console, or the CLI. The cluster is the `ClusterArn` output. The task definition family is
`bccm-collect-<stack-name>` (`aws ecs list-task-definitions` shows it). The subnets are the `SubnetIds` you
deployed with. The security group is the stack's `TaskSecurityGroup` resource (`aws cloudformation
describe-stack-resources --stack-name bccm --logical-resource-id TaskSecurityGroup`).

```sh
aws ecs run-task --region ap-south-1 --launch-type FARGATE --cluster <ClusterArn> \
  --task-definition bccm-collect-bccm \
  --network-configuration "awsvpcConfiguration={subnets=[subnet-xxxxxxxx,subnet-yyyyyyyy],securityGroups=[<TaskSecurityGroup id>],assignPublicIp=DISABLED}"
```

The task:

1. downloads the profile;
2. runs `bccm collect aws`, which writes raw evidence to the bucket;
3. writes the redacted gap report and GRC export;
4. uploads them to `s3://<evidence-bucket>/reports/<IST date>/`.

To run the same steps by hand from a machine with access to the bucket and the redaction key
(`BCCM_REDACTION_KEY`, hex, at least 32 bytes; the stack's secret holds the key, and for a trial run you can
use your own):

```sh
export BCCM_REDACTION_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')   # trial only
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

With `-o manifest.csv` the template is a CSV with the manifest columns, plus `manifest-controls.csv` listing
the controls that need manual evidence. With `-o manifest.xlsx` both are sheets of one workbook. Other file
types are refused. Dates are `YYYY-MM-DD`; a `document_date` or `attested_on` later than today (UTC) is
rejected.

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
- `attested` is a person's statement, not a check. `stale` means the evidence (an attestation, or the
  newest automated result) is older than the control's freshness window (daily 2 days, monthly 31,
  quarterly 92, annual 366). `incomplete` means some of the evidence a control needs is missing.
- `not_assessed` means nothing has been collected for the control.

For each control and account, the newest collection run that produced any record for it wins, and replaces
everything older: a later `pass` replaces an earlier `fail` (and the other way round), and a clean run clears an
earlier `error`. The control is `not_assessed` for that account only when the newest run has no `pass`, `fail`
or `error` for it (for example, the service is off): an old `pass` is not kept. If one check disappears while
other checks for the same control and account still report in the newest run, the result comes from those
other checks.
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
2. Log in to ECR, build the new image, push it, and note the digest (step 3).
3. Redeploy `compliance-account.yaml` with the new template and the new `ImageUri`, keeping every other
   parameter. Redeploy `member-readonly-role.yaml` only if the release notes say the role changed.
4. Run once manually (step 7).

Evidence is untouched by an upgrade: the bucket and its key are retained, locked object versions stay, and
the new version reads the earlier evidence. Keep the redaction secret as it is, because a new key changes
every token and earlier reports would no longer match.
