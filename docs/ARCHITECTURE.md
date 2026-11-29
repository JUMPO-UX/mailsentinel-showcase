# Architecture & Multi-Tenant Design

This document summarizes the AWS architecture of MailSentinel as designed in Terraform (`infra/bootstrap`, `infra/environments/dev`, `infra/environments/prod`) and validated live in `eu-west-3` on `2026-11-29`.

## 1. Component overview

MailSentinel is intentionally built as a **modular monolith** (FastAPI API + bounded `dnspython` analyzer inside one hardened container) rather than microservices or EKS. Keeping DNS query validation, CNAME chain enforcement, per-scan deadlines, JWKS caching, and security middleware inside one process keeps the blast radius auditable and aligns the timeout chain end-to-end:

- **Scan deadline:** `30s` (`MAILSENTINEL_SCAN_TIMEOUT_SECONDS`)
- **ALB idle timeout & target deregistration delay:** `45s` (`scan_timeout + 15s`)
- **ECS Fargate `stopTimeout`:** `60s` (`scan_timeout + 30s`)
- **Uvicorn keep-alive timeout:** `120s` (strictly greater than ALB idle timeout to avoid `502` race conditions)

All four values are cross-checked automatically in CI by static Terraform-to-Python contract tests.

## 2. Identity & multi-tenant boundary

```mermaid
sequenceDiagram
  autonumber
  participant SPA as React Console (PKCE S256)
  participant Cog as Amazon Cognito Hosted UI
  participant Lmb as Pre-Token V2_0 Lambda
  participant API as FastAPI (ECS Fargate)
  participant DDB as DynamoDB (TENANT#id)

  SPA->>Cog: /oauth2/authorize (code + S256 challenge)
  Cog->>Lmb: Pre-Token Generation V2_0 (userAttributes)
  alt Missing or invalid custom:tenant_id
    Lmb--xCog: SignInUnavailableError (fail-closed)
  else Valid custom:tenant_id
    Lmb-->>Cog: Inject tenant_id into access token
    Cog-->>SPA: Authorization code -> RS256 access token (15m)
  end
  SPA->>API: Authorization: Bearer <access_token>
  API->>API: Reject client tenant_id (query / path / JSON)
  API->>API: Verify RS256 signature via pinned issuer JWKS
  API->>DDB: GetItem / Query scoped to pk = TENANT#<tenant_id>
  DDB-->>API: Tenant-scoped items only
```

Key invariants enforced in both code and Terraform:

1. **Immutable tenant attribute.** `custom:tenant_id` is declared `mutable = false` in Cognito and excluded from the SPA client's `write_attributes`.
2. **Fail-closed token enrichment.** The `Pre-Token Generation V2_0` Lambda is pure Python stdlib with zero network calls. If `custom:tenant_id` is absent or fails `^[A-Za-z0-9_-]{1,64}$`, sign-in aborts with a fixed generic error (`SignInUnavailableError`).
3. **Access-token-only API authentication.** The backend accepts only RS256 access tokens (`token_use == "access"`) matching the configured issuer and `client_id`, rejecting banned JWS headers (`jwk`, `jku`, `x5u`, `x5c`, `crit`) and `alg != RS256`.
4. **Role authority in DynamoDB.** User roles (`TENANT_ADMIN`, `VIEWER`) and account active/disabled state are fetched from `TENANT#<tenant_id>` / `USER#<sub>` on every request rather than trusted from client claims.
5. **Single-table key isolation.** Every domain, scan, finding, quota, lease, and audit record is stored under `pk = TENANT#<tenant_id>`. Pagination cursors bind the tenant identifier, `gsi2` lookups filter on exact `TENANT#<tenant_id>`, and cross-tenant ID lookups return the exact same `404` payload as nonexistent IDs.

## 3. IAM permissions boundaries & KMS isolation

Every IAM role provisioned by Terraform carries a matching **IAM permissions boundary** (`boundary-*`) that explicitly denies IAM user/key creation and attachment of AWS managed admin policies (`AdministratorAccess`, `IAMFullAccess`, `PowerUserAccess`):

| Role | Least-privilege scope | Key guardrails |
| --- | --- | --- |
| ECS Task Role | DynamoDB item ops (`GetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, `Query`) on one table + `gsi1`/`gsi2`, KMS `Decrypt`/`GenerateDataKey` on data CMK, Cognito `AdminCreateUser` on one pool, CloudWatch `PutMetricData` in namespace `MailSentinel` | **No `dynamodb:Scan`**, no `Batch*`, no `secretsmanager:GetSecretValue`, no `sts:*`/`iam:*`; KMS restricted by `kms:ViaService = dynamodb.<region>.amazonaws.com` |
| ECS Execution Role | ECR pull on one repository, CloudWatch Logs stream/put on one ECS log group, KMS `Decrypt` on logs CMK | KMS restricted by `kms:ViaService = logs.<region>.amazonaws.com` and `kms:EncryptionContext:aws:logs:arn` |
| GitHub OIDC Plan Role | Read-only Terraform state/plan checks | Compact permissions boundary verified `<= 6,144` chars by CI policy test; exact GitHub OIDC `sub` binding |
| GitHub OIDC Deploy Role (`dev` only) | ECR image push to one repository only | Explicitly denies `ecs:*` and `iam:PassRole`; **not created in `prod`** (human `terraform apply` on immutable image digest) |
| Service Delivery Roles | CloudTrail Logs, VPC Flow Logs, EventBridge S3 deletion alerts -> encrypted SNS | `aws:SourceAccount` and `aws:SourceArn` confused-deputy conditions on every trust policy |

Five dedicated KMS customer-managed keys separate encryption domains per environment (`data`, `logs`, `secrets`, `cloudtrail`, `ecr`), each with automatic key rotation enabled and service-scoped key policies.

## 4. Network & environment split (`dev` demo vs `prod`)

| Dimension | `infra/environments/dev` (Live Demo Profile) | `infra/environments/prod` (Target Production Design) |
| --- | --- | --- |
| Region | `eu-west-3` (single-region) | `eu-west-3` (single-region; cross-region replication tracked under `CKV_AWS_144` pre-prod gap) |
| ECS task placement | 1 Fargate task in public subnet (no NAT Gateway, `$0` NAT cost) | 2 Fargate tasks in private subnets behind NAT + S3/DynamoDB Gateway Endpoints |
| Edge WAF | Disabled (`$0` WAF cost) | Guarded by Terraform `check "prod_edge_tls_and_waf"` warning if `enable_waf = false` or `acm_certificate_arn = ""` |
| ECS egress rules | DNS `53` UDP/TCP restricted to VPC resolver (`cidrhost(vpc_cidr, 2)/32`); HTTPS `443` outbound for Cognito JWKS / optional MTA-STS | Same least-privilege egress rules through NAT |
| Cognito MFA & tokens | MFA configurable in dev; 15m access/ID tokens, 60m refresh token | MFA `ON` mandatory; 15m access/ID tokens, 60m refresh token |
| Deletion protection | Disabled to allow clean demo teardown | Enabled on ALB, DynamoDB table, and Cognito user pool |

## 5. Blast radius & `ADR 0060` (Honest architectural limit)

In the current architecture, all tenants in an environment share one ECS task role, one DynamoDB table, and one data KMS CMK. IAM does **not** currently enforce `dynamodb:LeadingKeys` per tenant:

- If an attacker achieves arbitrary code execution inside the hardened Fargate container (non-root `65532:65532`, read-only rootfs, `ALL` capabilities dropped, no shell, ECS Exec disabled), the compromised process could use the ECS task metadata credentials to read or write items across all tenants in that environment's DynamoDB table and call `cognito-idp:AdminCreateUser` on that environment's pool.
- Static IAM policies alone cannot stop a compromised multi-tenant process from requesting credentials for arbitrary tenants unless a separate external session broker gates `sts:AssumeRole` with `dynamodb:LeadingKeys` scoped to active sessions.
- That brokered isolation architecture is documented in **`ADR 0060`** (`Status: Proposed`) and explicitly deferred rather than overstated as implemented.
