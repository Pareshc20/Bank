# bccm AWS in-tenancy deployment

Everything here runs inside the bank's own AWS organisation. Raw evidence stays in the bank's evidence
bucket. Only redacted reports are written under `reports/`. All templates refuse any region other than
`ap-south-1` (Mumbai) or `ap-south-2` (Hyderabad).

| Template | Where | What it does |
|---|---|---|
| `compliance-account.yaml` | the bank's dedicated compliance account | evidence bucket, redaction key, scheduled Fargate task |
| `member-readonly-role.yaml` | every in-scope account (StackSet) | the `bccm-readonly` role the task assumes |
| `baseline-optional/*.yaml` | as the bank decides | Config, Security Hub (CIS), GuardDuty and an organisation trail. **Optional, not part of the runtime** |

## 1. Compliance account (`compliance-account.yaml`)

Parameters:

- `EvidenceRetentionDays`: Object Lock retention in days. No default, minimum 180.
- `ImageUri`: the container image.
- `ScheduleExpression`: when the task runs. Default `cron(30 20 * * ? *)`, which is 20:30 UTC (02:00 IST).
- `OrgId`: the AWS Organizations ID.
- `ProfileS3Key`: where the engagement profile sits in the evidence bucket.
- `BreakGlassRoleArn`: the role allowed to delete objects or change the bucket's Object Lock settings.
- `VpcId` and `SubnetIds`: where the task runs.

It creates:

- **Evidence bucket.**
  - Object Lock in COMPLIANCE mode, with a default retention of `EvidenceRetentionDays`.
  - Versioning on, and all public access blocked.
  - SSE-KMS with a customer-managed key that has rotation enabled.
  - A bucket policy that denies any request without TLS. It also denies `s3:PutBucketObjectLockConfiguration` and `s3:DeleteObject*` to everyone except `BreakGlassRoleArn`.
  - The bucket and the key are kept (`Retain`) when the stack is deleted. Locked object versions cannot be removed before their retention ends, even by the root user.
- **Redaction key.** A Secrets Manager secret holding a generated 64-character hex key (32 bytes).
  - ECS injects it into the container as `BCCM_REDACTION_KEY`, through the task definition's `Secrets`.
  - Only the task execution role may read it. The task role has no Secrets Manager access.
  - Do not rotate or replace it unless you mean to. A new key changes every redaction token, so tokens in earlier reports no longer match.
- **Runtime.** An ECR repository (immutable tags, scan on push), an ECS cluster, a Fargate task definition and an EventBridge schedule.
  - The task runs `deploy/aws/entrypoint.py`, which:
    1. downloads the profile from `s3://<bucket>/<ProfileS3Key>`;
    2. runs `bccm collect aws <profile> --store s3://<bucket>/evidence`;
    3. writes `bccm gap-report … --redacted` and `bccm grc-export … --redacted`;
    4. uploads both to `s3://<bucket>/reports/<IST date>/`.
  - It stops with a non-zero exit at the first failed step.
  - The task has a read-only root filesystem with a scratch volume at `/tmp`, and a security group that allows HTTPS egress only.
  - Use private subnets with a NAT gateway, or VPC endpoints, for every AWS API the checks call.
- **Task role.**
  - `sts:AssumeRole` on `arn:aws:iam::*:role/bccm-readonly`, with an `aws:PrincipalOrgID` = `OrgId` condition as defence-in-depth. What actually limits which accounts the task can enter is the member role's trust policy, which trusts only this task role.
  - `s3:PutObject`, `s3:GetObject` and `s3:ListBucket` on the evidence bucket only.
  - The KMS key policy lets this role use the key only through S3 (`kms:ViaService`).
- **Logs.** A CloudWatch log group, encrypted with the same key, with 365-day retention.

Deploy (needs `CAPABILITY_IAM`). The ECR repository is created by this stack, so the real image cannot exist
before the first deploy. Follow the same bootstrap as `docs/aws-runbook.md` (steps 2 and 3): deploy with a
placeholder `ImageUri`, build and push the image, then update the stack with the image digest. Until the
update, scheduled runs fail harmlessly because the placeholder cannot be pulled.

1. Deploy with a placeholder image:

   ```sh
   aws cloudformation deploy --region ap-south-1 --stack-name bccm \
     --template-file deploy/aws/compliance-account.yaml --capabilities CAPABILITY_IAM \
     --parameter-overrides EvidenceRetentionDays=2555 ImageUri=placeholder.invalid/bccm:pending \
       OrgId=o-xxxxxxxxxx ProfileS3Key=config/profile.yaml \
       BreakGlassRoleArn=arn:aws:iam::<compliance-account>:role/<break-glass> \
       VpcId=vpc-… SubnetIds=subnet-…,subnet-…
   ```

2. Build the image from the repository root and push it to the `RepositoryUri` output (log in to ECR first):

   ```sh
   docker build -t bccm .
   docker tag bccm <RepositoryUri>:0.2.0
   docker push <RepositoryUri>:0.2.0
   ```

3. The repository has immutable tags, so reference the image by digest. Update the stack with the same
   parameters, changing only `ImageUri`:

   ```sh
   aws cloudformation deploy --region ap-south-1 --stack-name bccm \
     --template-file deploy/aws/compliance-account.yaml --capabilities CAPABILITY_IAM \
     --parameter-overrides EvidenceRetentionDays=2555 ImageUri=<RepositoryUri>@sha256:<digest> \
       OrgId=o-xxxxxxxxxx ProfileS3Key=config/profile.yaml \
       BreakGlassRoleArn=arn:aws:iam::<compliance-account>:role/<break-glass> \
       VpcId=vpc-… SubnetIds=subnet-…,subnet-…
   ```

4. Upload the engagement profile to `ProfileS3Key`.

The image's default entrypoint is the `bccm` CLI, but the task definition overrides it: the scheduled task
runs `python /app/deploy/aws/entrypoint.py` as a non-root user. The image contains the package, its pinned
dependencies (`deploy/aws/requirements.txt`) and the content (registers, controls, overlays, mappings, checks).
It contains no engagement profile.

## 2. Member accounts (`member-readonly-role.yaml`)

Deploy the template as a StackSet to every account in `in_scope_accounts`, in `ap-south-1` only (IAM is global). Set `ComplianceTaskRoleArn` to the `TaskRoleArn` output of step 1. The StackSet needs `CAPABILITY_NAMED_IAM`, because the role name is fixed as `bccm-readonly`.

The role trusts only that task role. Its permissions:

- **AWS managed policy `SecurityAudit`.**
- **An inline `Allow` for read calls the checks make that SecurityAudit (version v95, 2026-11-13) does not grant:**

  | Action | Needed by |
  |---|---|
  | `cloudhsm:DescribeClusters` | `ctl-kms-004-no-active-cloudhsm` (custodian `aws.cloudhsm-cluster`) |
  | `cloudhsm:ListTags` | same policy; c7n reads tags of the CloudHSM clusters it lists |
  | `elasticfilesystem:ListTagsForResource` | `ctl-dl-001-efs-outside-india`, `ctl-kms-001-efs-unencrypted` (c7n `aws.efs` tag augment) |
  | `macie2:GetMacieSession` | native collector `macie-status` (CTL-DLC-001) |

  `tests/test_deploy_aws.py::test_member_role_covers_check_permissions` checks the coverage. It takes every permission c7n declares for the custodian policies, plus the native collectors' API calls, and checks each one against a snapshot of SecurityAudit (`tests/fixtures/aws/security-audit-actions.json`) plus this inline policy. It also checks that no needed action falls under the explicit Deny below.

  **The snapshot is unverified.** It was taken from a third-party mirror of AWS managed policies, not from AWS directly; its `_source` field says where it came from. Before relying on it, compare it with `aws iam get-policy-version --policy-arn arn:aws:iam::aws:policy/SecurityAudit --version-id v95` (or the current default version), and refresh it when AWS changes the managed policy.
- **An explicit `Deny` on data-plane reads:** `s3:GetObject*`, `dynamodb:GetItem`, `dynamodb:BatchGetItem`, `dynamodb:Query`, `dynamodb:Scan`, `dynamodb:PartiQLSelect`, `secretsmanager:GetSecretValue`, `kms:Decrypt`, `rds-data:*`, `rds:DownloadDBLogFilePortion`, `rds:DownloadCompleteDBLogFile`, `ssm:GetParameter*`, `logs:GetLogEvents`, `logs:FilterLogEvents`, `logs:StartQuery`, `logs:GetQueryResults`, `kinesis:GetRecords`, `sqs:ReceiveMessage`, `athena:GetQueryResults`, `ec2:GetConsoleOutput`, `ec2:GetConsoleScreenshot` and `lambda:GetFunction` (which returns a download link to the function code). The `Deny` applies even if SecurityAudit or another policy ever allows them.

Organisation-level checks (`org-region-guardrail`) need Organizations read access. They report `not_assessed` unless the role is also deployed in the management account or in a delegated administrator account.

## 3. Optional baseline (`baseline-optional/`)

These stacks **change the bank's environment and add recurring AWS cost**. They are not part of the bccm runtime, and the runtime templates create none of these resources. The bank should run them only under its own change approval (decision D7). They exist so that checks that read these services have something to read.

| Template | Creates | Cost driver |
|---|---|---|
| `config-recorder.yaml` | AWS Config recorder (all supported types) and delivery channel to an existing bucket in an Indian region | per configuration item recorded |
| `securityhub-cis.yaml` | Security Hub with the CIS AWS Foundations Benchmark v1.2.0 standard | per security check and finding ingested; needs Config |
| `guardduty.yaml` | GuardDuty detector | per GB of logs and events analysed |
| `org-trail.yaml` | organisation CloudTrail trail to a new bucket with Object Lock (COMPLIANCE), SSE-KMS | S3 storage and KMS requests; data events are not enabled |

Notes on the baseline templates:

- **`securityhub-cis.yaml`** sets `ControlFindingGenerator: STANDARD_CONTROL` and uses CIS v1.2.0. The `securityhub-findings` collector matches findings whose GeneratorId starts with `arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark`, and only v1.2.0 with per-standard findings produces that GeneratorId.
- **`config-recorder.yaml`:** set `IncludeGlobalResourceTypes=true` in one region only.
- **`org-trail.yaml`:** deploy it in the management account, or in the CloudTrail delegated administrator account.
