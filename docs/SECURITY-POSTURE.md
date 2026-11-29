# Security Posture, AppSec Remediations & Exception Governance

MailSentinel was built threat-model-first (STRIDE + attack surface + abuse cases + data-flow maps) and subjected to consolidated security reviews followed by targeted hardening passes.

## 1. Key AppSec & CloudSec controls implemented

| Area | Control implemented |
| --- | --- |
| **Fail-closed production config (`SR-01`)** | Shipped container defaults to `APP_ENV=production` and `MAILSENTINEL_REPOSITORY=dynamodb`. Starting without complete production Cognito/DynamoDB/CORS settings exits non-zero (verified in CI Docker smoke test). Local mode refuses non-loopback DynamoDB endpoints. |
| **Anti-lockout rate limiting (`SR-02`)** | ALB configured with `xff_header_processing_mode = "append"`; the API reads the rightmost ALB-appended peer address so a spoofed `X-Forwarded-For` header cannot lock out legitimate users, and valid tokens bypass failed-auth counters. |
| **Least-privilege GitHub OIDC (`SR-03`, `SR-04`)** | `dev` deploy role is strictly ECR push-only (`ecs:*` and `iam:PassRole` explicitly denied); `prod` creates no deploy role. Scan and `terraform plan` run before human approval; live rollout requires a human `terraform apply` on an immutable image digest. |
| **Anti-enumeration invitations (`SR-06`)** | Inviting an email already registered in another tenant returns the exact same `202` response, pending invitation row, pagination position, audit event, and hourly cap (`20/hr`) as a free address; Cognito `AdminCreateUser` runs asynchronously only for free addresses using an atomic DynamoDB uniqueness lock. |
| **DNS & MTA-STS SSRF defenses (`SR-07`, `SR-08`)** | Recursive CNAME chains are validated at every hop against blocked internal/reserved targets; MTA-STS HTTPS policy fetching is off by default, refuses all HTTP redirects, enforces `text/plain` + bounded chunked decoding, and shares a single per-scan deadline. |
| **Abandonment-safe scan leases (`SR-09`)** | Concurrent scan leases (`max 2` per tenant) expire automatically via DynamoDB TTL (`expires_at`) so an interrupted request cannot permanently wedge a tenant. |
| **Unauthenticated DoS caps (`SR-10`)** | Pre-auth ASGI middleware enforces `Content-Length` requirement (`411`), streamed body size limits (`413`), JSON nesting depth `<= 8` (`400`), and strict Pydantic `extra="forbid"` (`422`). |
| **Structured telemetry & S3 deletion alerts (`SR-16`, `CKV2_AWS_62`)** | Six structured JSON security events (`api_error`, `auth_failure`, `authz_denial`, `dns_scan_failure`, `rate_limited`, `user_invitation_refused`) feed matching CloudWatch metric filters and alarms (1:1 enforced by CI). S3 EventBridge notifications alert the encrypted SNS topic on manual `Delete Object` actions across state and audit buckets via a dedicated IAM delivery role. |
| **Hardened container & supply chain** | Chainguard Python 3.15 distroless-style runtime (no shell, non-root `65532:65532`, read-only rootfs, `drop: ["ALL"]`, ECS Exec disabled), pinned lockfiles (`pip-audit` 0 vulns), Syft SPDX SBOM (`60` packages), and fail-closed Trivy HIGH/CRITICAL gate (`0` findings). |

## 2. 90-day expiring security exception register

CI enforces a strict, fail-closed exception policy on Checkov (`3.4.11`) and Trivy:

- **`CRITICAL` findings are never exemptable.** A `CRITICAL` row causes the policy validator itself to reject the register.
- **Exact resource scoping.** Every Checkov exception must name one check ID and one exact Terraform resource address (no wildcards) and match an inline `#checkov:skip` comment 1:1 in both directions.
- **90-day maximum expiry.** Expired rows or dates more than 90 days in the future fail CI automatically.
- **No prod-weakening mask (`SR-21`).** Verified by a negative experiment: weakening production PITR, log retention, or multi-region CloudTrail immediately fails Checkov with 4 blocking findings despite all active exceptions.

### Current active Checkov exceptions (`19` rows, all expiring `2027-02-26`)

| Category | Count | Summary & closure requirement |
| --- | ---: | --- |
| Structural AWS / Checkov modeling limits | `11` | KMS key-policy `Resource: "*"` & account delegation (`CKV_AWS_356/111/109`), port-80 redirect-only SG rule (`CKV_AWS_260`), empty Secrets Manager shell (`CKV2_AWS_57`), cross-module SG attachment graph (`CKV2_AWS_5`), and ALB log SSE-S3 platform limit (`CKV_AWS_145`) |
| Synchronous stdlib Lambda design mismatches | `2` | `pre_token` Lambda `CKV_AWS_116` (Cognito invokes synchronously; async DLQ cannot receive failures) and `CKV_AWS_117` (zero network/AWS calls; VPC ENIs add auth-path failure surface without restricted egress) |
| **Real production gaps (tracked to close pre-prod)** | **`6`** | **`CKV_AWS_272`** (AWS Signer code signing for `pre_token` Lambda, which sets every token's `tenant_id`), **`CKV_AWS_144` ×4** (cross-region S3 replication for state, access-log archive, ALB logs, and CloudTrail buckets), and **`CKV_AWS_145`** on the access-log archive bucket (SSE-S3 server-access-log target constraint vs CMK-compatible audit path) |

## 3. Known limitations & pre-production checklist

Before any real production customer onboarding, the following documented gaps must be closed:

1. **Tenant isolation below the application (`ADR 0060 — Status: Proposed`).** Decide whether to keep pooled application-layer isolation or introduce a dedicated `sts:AssumeRole` session broker enforcing `dynamodb:LeadingKeys`.
2. **Real Checkov pre-prod gaps (6 rows above).** Implement AWS Signer for `pre_token` (`CKV_AWS_272`), cross-region replication + tested recovery (`CKV_AWS_144` ×4), and a CMK-compatible S3 access audit path (`CKV_AWS_145`).
3. **Production email delivery (`ADR 0095`).** Migrate Cognito invitation emails from the default Cognito sender to Amazon SES.
4. **Invitation residuals (`SR-06`).** Durable queue/retry for the deferred Cognito `AdminCreateUser` call and an operator procedure for releasing cancelled/expired email locks.
5. **Production edge & hosting.** DNS-validated public ACM certificate, `enable_waf = true`, and static frontend hosting with HTTP Content-Security-Policy headers (`SR-18`).
6. **Observability depth.** Request correlation IDs in error responses/logs, CloudTrail CloudWatch log metric alarms in `prod`, and distributed rate limiting (current rate limiter is per-task in memory).
