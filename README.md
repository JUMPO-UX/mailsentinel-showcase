# MailSentinel (showcase)

Multi-tenant AWS Email & DNS Security Posture SaaS assessing eight mail-authentication and DNS transport controls per tenant domain: **SPF**, **DKIM**, **DMARC**, **MX**, **MTA-STS**, **TLS-RPT**, **DNSSEC**, and **CAA**. MailSentinel sits strictly outside the mail path — it never receives, stores, or relays customer email.

> **Portfolio showcase extracted from a larger private repository; full codebase available on request for evaluation.** This is a personal hands-on AWS Cloud Security and DevSecOps engineering project — my daily professional cloud is Microsoft Azure, and I built MailSentinel end-to-end on AWS (`eu-west-3`) to design, harden, automate, and live-validate a realistic multi-tenant SaaS workload. The full production-oriented repository remains private; this showcase publishes the architecture, security controls, curated code excerpts, CI/CD security gates, honest trade-offs, and dated live AWS validation evidence.

## Problem & positioning

Email spoofing and downgrade attacks succeed when domains publish missing, misconfigured, or overly permissive DNS mail policies. Security teams and MSPs need repeatable, tenant-isolated assessments with clear scoring and actionable remediation — without handing the scanner access to mailbox content or allowing one customer to query another customer's inventory.

MailSentinel focuses on enforcing that tenant boundary consistently across layers:

- **Identity & token contract.** Amazon Cognito Hosted UI (`OAuth2 Authorization Code + PKCE S256`) paired with a fail-closed `Pre-Token Generation V2_0` Lambda trigger that injects an immutable `custom:tenant_id` into the access token's `tenant_id` claim. The API never accepts `tenant_id` from request paths, query strings, headers, or JSON bodies.
- **Data boundary.** Single-table DynamoDB keyed by `TENANT#<id>` partition prefixes with tenant-bound pagination cursors and five dedicated KMS customer-managed keys (`data`, `logs`, `secrets`, `cloudtrail`, `ecr`).
- **Hardened compute & edge.** Public ALB enforcing HTTP-to-HTTPS `301` redirect and `TLS 1.3` (`ELBSecurityPolicy-TLS13-1-2-2021-06`) in front of a hardened Chainguard Python ECS Fargate container (`UID 65532:65532`, read-only root filesystem, `ALL` Linux capabilities dropped, no shell, ECS Exec disabled).
- **DevSecOps & governance.** Modular Terraform with IAM permissions boundaries on every role, GitHub OIDC federation (no long-lived AWS keys), an 11-job GitHub Actions CI gate, and a strict 90-day expiring security exception register.

## Architecture

```mermaid
flowchart TB
  User["Operator / React SPA<br/>(OAuth2 PKCE S256)"]
  Cognito["Amazon Cognito Hosted UI<br/>(Immutable custom:tenant_id)"]
  PreToken["Pre-Token V2_0 Lambda<br/>(Fail-closed tenant_id claim)"]
  ALB["Application Load Balancer<br/>(HTTP 80 -> 301, HTTPS 443 TLS 1.3)"]
  ECS["ECS Fargate — FastAPI + DNS Analyzer<br/>(UID 65532, read-only rootfs, drop ALL)"]
  DDB["DynamoDB Single-Table<br/>(TENANT#id partition keys)"]
  KMS["5 Dedicated KMS CMKs<br/>(data, logs, secrets, trail, ecr)"]
  Obs["CloudWatch Logs & 9 Alarms<br/>+ SNS + AWS Budgets"]
  Audit["CloudTrail + S3 Audit Archive<br/>+ EventBridge S3 Delete Alerts"]
  IaC["Modular Terraform IaC<br/>+ IAM Permissions Boundaries"]
  CI["11-Job GitHub Actions DevSecOps CI<br/>+ GitHub OIDC -> Amazon ECR"]

  User -->|OAuth2 PKCE S256| Cognito
  Cognito -->|Sync V2_0 trigger| PreToken
  PreToken -->|Injects tenant_id| Cognito
  User -->|HTTPS 443 + Bearer JWT| ALB
  ALB -->|HTTP 8080 /health & /api/v1| ECS
  ECS -.->|RS256 JWKS verify| Cognito
  ECS -->|Scoped TENANT# queries| DDB
  KMS -->|Encrypts via kms:ViaService| DDB
  KMS -->|Encrypts logs & trail & ECR| Obs
  KMS -->|Encrypts trail bucket| Audit
  ECS -->|Structured JSON events| Obs
  Audit -.->|AWS API audit| ALB
  Audit -.->|AWS API audit| DDB
  IaC -.->|Provisions & bounds roles| ECS
  CI -->|OIDC push digest| ECS
```

More detail on network topology, IAM boundaries, KMS conditions, and the multi-tenant isolation model: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Live AWS validation (`2026-11-29`, `eu-west-3`)

All figures below are strictly measured from the live AWS `dev` deployment in `eu-west-3` on `2026-11-29` and the corresponding hosted GitHub Actions CI run (`11/11` jobs green in `63s`). Full breakdown: [`docs/VALIDATION-RESULTS.md`](docs/VALIDATION-RESULTS.md).

### Live AWS runtime & multi-tenant isolation checks

| Control verified live in AWS (`eu-west-3`) | Measured result |
| --- | --- |
| Edge transport & TLS negotiation | HTTP `80` -> `301 Moved Permanently` to HTTPS `443`; HTTPS `443` negotiated **`TLSv1.3`** (`ELBSecurityPolicy-TLS13-1-2-2021-06`, `TLS_AES_128_GCM_SHA256`) |
| HTTP security response headers on live ALB | **`9/9`** verified (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `CSP`, `CORP`, `Permissions-Policy`, `Cache-Control: no-store`, `X-Permitted-Cross-Domain-Policies`) |
| Cognito Hosted UI PKCE (`S256`) + `Pre-Token V2_0` Lambda | Live RS256 access tokens minted with injected `tenant_id` (`ttl=900s`); missing/invalid `custom:tenant_id` rejected fail-closed (`SignInUnavailableError`) |
| Cross-tenant isolation (two live tenants) | Cross-tenant `GET /domains/{id}`, `POST /domains/{id}/scans`, `DELETE /domains/{id}`, `GET /scans/{id}`, `GET /scans/{id}/findings` -> **`404`**; cross-tenant `GET /domains` -> **`0`** items |
| Auth & input spoofing guards | Missing/invalid/expired JWT -> **`401`**; `?tenant_id=`, percent-encoded `?%74enant_id=`, JSON body `tenant_id` -> **`400`**; unknown JSON fields -> **`422`**; local dev-token endpoint in prod -> **`404`** |
| Live DNS security scans (ECS Fargate) | Two live `scan_status: "completed"` scans (`8/8` checks each persisted in DynamoDB): `example-tenant.org` (placeholder) scored **`64/100`** and `cloudflare.com` scored **`75/100`**; dashboard average **`70/100`**; **`16`** findings persisted |
| Runtime logs & alarms | **`9/9`** CloudWatch alarms in `OK` state; **`0`** `dns_scan_failure` events after fix rollout; **`0`** leaked tokens, passwords, or secrets in CloudWatch Logs |

### Hosted GitHub Actions DevSecOps CI (`11/11` jobs green in `63s`)

| Gate | Measured result |
| --- | --- |
| Backend tests (shipped Python 3.15 image, `--network none`) | **`123 passed`** (including 7 negative multi-tenant isolation tests + real loopback UDP/TCP DNS tests) |
| Pipeline policy/contract & `pre_token` trigger tests | **`72 passed`** (`63` IaC/policy contract tests + `9` `pre_token` Lambda tests) |
| Frontend lint, unit tests, typecheck, build | **`50 passed`** across 15 suites, `tsc -b` clean, `vite build` clean |
| Checkov (`3.4.11`) + 90-day exception gate | **`603 passed / 0 failed / 26 documented time-boxed skips`** across **`164`** Terraform resources (`19` active rows, 1:1 with inline skips) |
| Semgrep SAST | **`0`** findings across **`316`** files (`338` rules) |
| `pip-audit` (runtime + dev lockfiles) | **`0`** known vulnerabilities |
| Gitleaks (full git history + working tree) | **`0`** leaks |
| Docker smoke test + Trivy + Syft SBOM | Bare image fails closed (`exit 1`); **`0`** HIGH/CRITICAL vulnerabilities, **`0`** secrets, **`0`** HIGH/CRITICAL misconfigs across **`60`** OS/Python packages |

### Two real bugs caught only during live AWS deployment — and fixed

Running the stack live in `eu-west-3` surfaced two real defects that mocked unit tests and offline `terraform validate` did not catch:

1. **Terraform / AWS ECS orphan target group (`InvalidParameterException`)**: When `acm_certificate_arn = ""` during initial bootstrap, the port 80 listener is redirect-only and the HTTPS 443 listener has `count = 0`, leaving `aws_lb_target_group.api` unassociated with any ALB listener. AWS ECS rejected `CreateService` even at `desired_count = 0`. **Fix:** Converted `load_balancer` on `aws_ecs_service.api` to a conditional `dynamic "load_balancer"` block gated on `var.acm_certificate_arn != ""`, paired with conditional `health_check_grace_period_seconds`, and locked the invariant with a static IaC contract test.
2. **Runtime `dnspython` `max_size` incompatibility (`TypeError`)**: Live Fargate DNS scans failed (`scan_status: "failed"`) because `DnspythonResolver._exchange()` passed `max_size=` to `dns.query.udp()`, which the shipped `dnspython` package does not accept — previously hidden because unit tests injected a fake `query_udp` callback. **Fix:** Removed the invalid keyword argument while keeping EDNS payload capping (`min(max_response_bytes, 1232)`), explicit `dns.flags.TC` TCP fallback, and post-receive wire-size enforcement, then added real loopback UDP/TCP socket regression tests and re-verified live `completed` scans on ECS Fargate.

## Live UI screenshots

Captured from the live React console authenticated via Cognito Hosted UI (`OAuth2 PKCE S256`) against the live `eu-west-3` ALB and ECS Fargate API (`Demo Alpha Org`, two live scanned domains, 16 persisted findings). All image metadata/EXIF chunks have been stripped.

### Dashboard

![MailSentinel live dashboard showing 2 domains, average score 70, 3 scans, and findings by status](screenshots/dashboard-live.png)

### Findings

![MailSentinel live findings table showing SPF, DKIM, DMARC, MX, MTA-STS, TLS-RPT, DNSSEC, and CAA check statuses](screenshots/findings-live.png)

### Recommendations

![MailSentinel live remediation recommendations for failed and warning SPF and DNSSEC findings](screenshots/recommendations-live.png)

## Security choices, trade-offs & honest limitations

Full security analysis, AppSec remediations (`SR-01..34`), and Checkov exception details: [`docs/SECURITY-POSTURE.md`](docs/SECURITY-POSTURE.md).

- **Cost-disciplined Free Plan demo network vs production posture.** The live demo ran in a single region (`eu-west-3`) with one Fargate task in a public subnet and no AWS WAF, CloudFront, or NAT Gateway to eliminate fixed hourly add-on charges during evaluation. The production Terraform root (`infra/environments/prod`) uses private subnets with NAT, MFA `ON`, deletion protection, and a `check "prod_edge_tls_and_waf"` plan warning guard.
- **Application-layer tenant isolation vs IAM session-broker isolation (`ADR 0060 — Status: Proposed`).** Tenant separation is enforced in the API and DynamoDB key model (`TENANT#<id>` bound to the verified Cognito access token). All tenants share one ECS task role and one DynamoDB table per environment; an IAM `sts:AssumeRole` broker with `dynamodb:LeadingKeys` is documented as `ADR 0060` (`Proposed`) and explicitly **not** implemented or claimed.
- **Ephemeral imported ACM certificate for zero-DNS demo TLS.** Live HTTPS `TLS 1.3` verification used a `$0` ephemeral self-signed CA and leaf certificate imported directly into ACM (`eu-west-3`), avoiding public DNS delegation delays while exercising the real ALB HTTPS 443 listener. Production requires a DNS-validated public ACM certificate.
- **90-day expiring Checkov exception governance.** A green Checkov gate (`603 passed / 0 failed / 26 skipped`) does not mean zero production gaps. `19` active exception rows (`expires: 2027-02-26`) remain under mandatory 1:1 CI enforcement: `11` structural scanner limitations plus `8` pre-prod/platform items — notably `CKV_AWS_272` (AWS Signer code signing for the `pre_token` Lambda), `CKV_AWS_144` (×4 cross-region S3 replication), and `CKV_AWS_145` (S3 server access log target SSE-S3 constraint).
- **Open ADRs & documented pre-production residuals.** `ADR 0060` (`Status: Proposed`) intentionally leaves per-tenant IAM session brokering unimplemented until multi-tenant scale justifies the operational complexity; accepted ADRs also explicitly track remaining pre-production prerequisites rather than hiding them (`ADR 0072` deferred Cognito invitation retry/email-lock release, `ADR 0092` multi-region S3 replication and CMK audit log path, and `ADR 0095` Amazon SES sender cutover and Lambda concurrency sizing).
- **Development disclosure.** Designed, built, and validated under the author's direction with AI coding agent assistance, backed by independent security review passes, static contract tests, hosted CI gates, and live AWS execution.

## What is in this repository

| Path | Content |
| --- | --- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | AWS topology, IAM boundaries, KMS conditions, multi-tenant model, and `ADR 0060` blast-radius analysis |
| [`docs/VALIDATION-RESULTS.md`](docs/VALIDATION-RESULTS.md) | Dated (`2026-11-29`) live AWS `eu-west-3` checks, 11-job CI metrics, and root-cause analyses of the two live-caught bugs |
| [`docs/SECURITY-POSTURE.md`](docs/SECURITY-POSTURE.md) | Threat model summary, AppSec remediation highlights, and 90-day Checkov exception register governance |
| [`excerpts/cognito/pre_token_handler.py`](excerpts/cognito/pre_token_handler.py) | Fail-closed Cognito `Pre-Token Generation V2_0` Lambda injecting `tenant_id` |
| [`excerpts/backend/middleware_security.py`](excerpts/backend/middleware_security.py) | 9 HTTP security headers, body size cap, JSON nesting cap, and client `tenant_id` rejection |
| [`excerpts/backend/token_verifier.py`](excerpts/backend/token_verifier.py) | RS256-only Cognito JWT verifier rejecting unsafe headers (`jwk`/`jku`/`x5c`) and non-access tokens |
| [`excerpts/backend/dns_resolver_excerpt.py`](excerpts/backend/dns_resolver_excerpt.py) | Bounded DNS UDP-to-TCP fallback resolver with CNAME chain validation and wire-size cap |
| [`excerpts/terraform/ecs_hardened_service.tf`](excerpts/terraform/ecs_hardened_service.tf) | Hardened Fargate task definition, `TLS 1.3` ALB listener, and conditional `dynamic "load_balancer"` fix |
| [`excerpts/terraform/iam_workload_boundary.tf`](excerpts/terraform/iam_workload_boundary.tf) | IAM Permissions Boundary, least-privilege ECS task role (`no dynamodb:Scan`), and KMS CMK `kms:ViaService` policy |
| `screenshots/` | Sanitized live UI captures (`dashboard-live.png`, `findings-live.png`, `recommendations-live.png`) |

The excerpts are curated snapshots from the private repository and are not standalone runnable modules.

## License

Copyright (c) 2026 JUMPO-UX. All rights reserved. See [`LICENSE`](LICENSE).
Published for reading and evaluation only; no reuse without written permission.
