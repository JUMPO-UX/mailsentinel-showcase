# Validation Results (`2026-11-29`, `eu-west-3`)

Every number in this document is strictly measured from:

1. **Live AWS deployment** of `infra/environments/dev` in `eu-west-3` on `2026-11-29` (Free Plan demo profile, ECS Fargate task revision 6 after deploying both live-caught bug fixes).
2. **Hosted GitHub Actions CI** (`11/11` jobs passing in `63s` on the exact commit deployed to ECS Fargate).

No figures are extrapolated or synthetic. Account IDs, ARNs, hostnames, bucket names, certificate UUIDs, and personal domains have been redacted or replaced with neutral placeholders (`example-tenant.org`).

## 1. Live AWS runtime & multi-tenant verification (`2026-11-29`, `eu-west-3`)

### Infrastructure & runtime posture verified live

- **ECS Fargate service:** `ACTIVE`, `desired: 1`, `running: 1`, `rolloutState: COMPLETED`, container image pushed by immutable `sha256` digest (~57 MiB Chainguard Python 3.15 image).
- **ALB target group health:** target IP on port `8080` -> **`healthy`** (`GET /health` -> `200 OK`, `{"status":"ok"}`; `GET /api/v1/health` -> `200 OK`, `{"status":"ok","version":"0.1.0"}`).
- **Edge TLS & redirect:**
  - `HTTP/1.1` port `80` -> `301 Moved Permanently` to `https://...:443/...`.
  - `HTTPS` port `443` negotiated **`TLSv1.3`** (`ELBSecurityPolicy-TLS13-1-2-2021-06`, cipher `TLS_AES_128_GCM_SHA256`) using a `$0` ephemeral self-signed CA + leaf certificate imported into ACM (private keys deleted immediately after import).
- **HTTP security response headers (`9/9` verified on live ALB responses):**
  - `strict-transport-security: max-age=63072000; includeSubDomains`
  - `x-content-type-options: nosniff`
  - `x-frame-options: DENY`
  - `referrer-policy: no-referrer`
  - `content-security-policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'`
  - `cross-origin-resource-policy: same-site`
  - `permissions-policy: geolocation=(), microphone=(), camera=()`
  - `cache-control: no-store`
  - `x-permitted-cross-domain-policies: none`
- **CORS allowlist:** Allowed origin returned `200 OK` with `access-control-allow-origin`; disallowed origin (`https://evil.example.com`) returned `400 Bad Request`.
- **CloudTrail & KMS:** Multi-region management trail active (`IsLogging: true`, `LatestDeliveryError: null`); 5 dedicated KMS CMKs active (`cloudtrail`, `data`, `ecr`, `logs`, `secrets`); AWS Budgets active (`1/2` Always Free budgets used); `0` NAT Gateways; `0` WAF ACLs.
- **CloudWatch Alarms:** All **`9/9`** alarms active and in **`OK`** state (`alb-target-5xx`, `api-errors`, `auth-failures`, `authz-denials`, `dns-scan-failures`, `ecs-cpu`, `ecs-running`, `rate-limited`, `user-invitation-refused`).

### Cognito Hosted UI PKCE (`S256`) & `Pre-Token V2_0` Lambda

- **Direct Lambda positive check (`custom:tenant_id` present):** Returned `StatusCode: 200` with `accessTokenGeneration.claimsToAddOrOverride.tenant_id` populated.
- **Direct Lambda fail-closed check (missing `custom:tenant_id`):** Returned `FunctionError: Unhandled` (`SignInUnavailableError: "Sign-in is not available for this account."`), blocking token issuance.
- **Live OAuth2 PKCE (`S256`) sign-in across two isolated tenants (`tenant-alpha` and `tenant-beta`):** Minted real RS256 Cognito access tokens (`token_use=access`, `ttl=900s`, injected `tenant_id`). Both ephemeral test users were deleted immediately after verification.

### Live cross-tenant isolation & negative security tests

| Test case | Live AWS HTTP status / outcome |
| --- | --- |
| Unauthenticated `GET /api/v1/domains` | **`401 Unauthorized`** |
| `tenant-beta` `GET /api/v1/domains` (while `tenant-alpha` owns 2 domains) | **`200 OK` (`0` domains returned)** |
| `tenant-beta` `GET /api/v1/domains/{alpha_domain_id}` | **`404 Not Found`** |
| `tenant-beta` `POST /api/v1/domains/{alpha_domain_id}/scans` | **`404 Not Found`** |
| `tenant-beta` `DELETE /api/v1/domains/{alpha_domain_id}` | **`404 Not Found`** |
| `tenant-beta` `GET /api/v1/scans/{alpha_scan_id}` | **`404 Not Found`** |
| `tenant-beta` `GET /api/v1/scans/{alpha_scan_id}/findings` | **`404 Not Found`** |
| Query string spoofing `?tenant_id=tenant-alpha` | **`400 Bad Request`** |
| Percent-encoded query spoofing `?%74enant_id=tenant-alpha` | **`400 Bad Request`** |
| JSON body spoofing `{"tenant_id": "tenant-alpha", ...}` | **`400 Bad Request`** |
| Unknown JSON request field (`extra="forbid"`) | **`422 Unprocessable Entity`** |
| Local dev-token endpoint (`POST /api/v1/auth/dev-token`) in production mode | **`404 Not Found`** |

### Live completed DNS security scans (`8/8` checks persisted in DynamoDB)

| Scanned domain (`tenant-alpha`) | `scan_status` | Score | Findings (`8/8` checks persisted) | `tenant-beta` cross-tenant lookup |
| --- | --- | ---: | --- | --- |
| `example-tenant.org` *(placeholder for owner's live test domain)* | **`completed`** | **`64/100`** | `mx: compliant`; `spf: warning`, `dnssec: warning`; `dkim`, `dmarc`, `mta_sts`, `tls_rpt`, `caa: unknown` | `GET /scans/{id}` -> **`404`**, `GET /scans/{id}/findings` -> **`404`** |
| `cloudflare.com` | **`completed`** | **`75/100`** | `dmarc`, `mx`, `mta_sts`, `tls_rpt`, `dnssec`, `caa: compliant` (6/8); `spf: failed`; `dkim: unknown` | `GET /scans/{id}` -> **`404`**, `GET /scans/{id}/findings` -> **`404`** |

- **`GET /api/v1/dashboard/summary` (`tenant-alpha`):** `domains: 2`, `scans: 3` (1 earlier failed scan prior to the `dnspython` fix + 2 live completed scans), **`average_score: 70`**, `findings_by_status: {compliant: 7, warning: 2, failed: 1, unknown: 6, not_applicable: 0}`.
- **DynamoDB persistence:** Verified **`16`** `FINDING#...` items plus `META`, `USER#...`, `DOMAIN#...`, `DOMAINNAME#...`, `SCAN#...`, `QUOTA#SCAN#...`, and `AUDIT#...` items all isolated under `pk = TENANT#tenant-alpha`.
- **CloudWatch Logs (task rev 6 stream):** **`0`** `dns_scan_failure` events and **`0`** leaked Bearer tokens, JWTs, passwords, or secrets.

### Live console UI captures

Captured from the live React console authenticated via Cognito Hosted UI (`OAuth2 PKCE S256`) against the `eu-west-3` ALB and ECS Fargate API (`Demo Alpha Org`, two live scanned domains, 16 persisted findings), with all image metadata and EXIF chunks stripped:

- [`screenshots/dashboard-live.png`](../screenshots/dashboard-live.png): Dashboard summary (`2` domains, average score `70`, `3` scans, findings breakdown by status).
- [`screenshots/findings-live.png`](../screenshots/findings-live.png): Per-control findings table across SPF, DKIM, DMARC, MX, MTA-STS, TLS-RPT, DNSSEC, and CAA.
- [`screenshots/recommendations-live.png`](../screenshots/recommendations-live.png): Remediation guidance for failed and warning SPF and DNSSEC findings.

## 2. Hosted GitHub Actions DevSecOps CI (`11/11` jobs green in `63s`)

Executed on the exact commit rolled out to ECS Fargate task revision 6 (`11/11` jobs succeeded, wall time `63s`):

| Job | Duration | Measured output |
| --- | ---: | --- |
| Workflow syntax (`actionlint` + `yamllint`) | 7s | `0` errors |
| Pipeline policy & `pre_token` trigger tests | 12s | **`72 passed`** (`63` policy/contract tests + `9` `pre_token` tests); `19` active Checkov exceptions validated (`expires: 2027-02-26`) |
| Python lint (`ruff check`) | 7s | All checks passed |
| Python format (`ruff format --check`) | 9s | `173` files formatted |
| Backend tests (shipped Python 3.15 image, `--network none`) | 39s | **`123 passed`**, `0` skipped (`test_tenant_isolation.py`: `7 passed`) |
| Frontend lint, unit tests, typecheck, build | 19s | `oxlint`: `0` errors; **`50 passed`** across 15 suites; `tsc -b` clean; `vite build`: 2,930 modules in `993ms` |
| Semgrep SAST | 24s | **`338` rules on `316` files: `0` findings** |
| `pip-audit` | 14s | `0` known vulnerabilities (`requirements.lock` & `requirements-dev.lock`) |
| Gitleaks | 11s | Full git history (`141` commits) + working tree: **`0` leaks** |
| Terraform `fmt`, `validate`, Checkov (`3.4.11`) | 53s | Valid on `bootstrap`, `dev`, `prod`; Checkov **`603 passed / 0 failed / 26 skipped / 0 parsing errors`** across **`164` resources** (`19` active rows) |
| Docker build, smoke test, Syft SBOM, Trivy | 60s | Bare image refused to start (`exit 1`); prod config healthy; Syft SBOM: **`60` packages**; Trivy: **`0` CRITICAL**, **`0` HIGH/UNKNOWN**, **`0` secrets**, **`0` HIGH/CRITICAL misconfigs** |

## 3. Two real bugs caught during live AWS deployment

### Bug 1: Terraform / AWS ECS orphan target group (`InvalidParameterException`)

- **Symptom during live `terraform apply`:** With `acm_certificate_arn = ""` for initial bootstrap, AWS ECS rejected `CreateService` (HTTP 400 `InvalidParameterException: The target group ... does not have an associated load balancer`), even with `ecs_desired_count = 0`.
- **Root cause:** When `acm_certificate_arn == ""`, port 80 is strictly redirect-only (`301` to 443) and `aws_lb_listener.https` has `count = 0`, leaving `aws_lb_target_group.api` unassociated with any ALB listener. Furthermore, AWS ECS rejects a non-null `health_check_grace_period_seconds` when no `load_balancer` block is configured.
- **Fix & regression guard:** Replaced unconditional `load_balancer` with `dynamic "load_balancer"` gated on `var.acm_certificate_arn != ""`, gated `health_check_grace_period_seconds` on the same condition (`null` when omitted), kept explicit `depends_on` on all ALB listeners, and added `test_ecs_service_attaches_load_balancer_only_when_https_listener_exists` to `.github/scripts/tests/test_contracts.py`. See [`excerpts/terraform/ecs_hardened_service.tf`](../excerpts/terraform/ecs_hardened_service.tf).

### Bug 2: Runtime `dnspython` `max_size` kwarg (`TypeError`)

- **Symptom during first live Fargate DNS scan:** `POST /api/v1/domains/{id}/scans` returned `201` and recorded quota + audit entries in DynamoDB, but completed with `scan_status: "failed"`, `score: null`, `findings_count: 0`, and emitted a structured `dns_scan_failure` event in CloudWatch Logs.
- **Root cause:** `DnspythonResolver._exchange()` called `dns.query.udp(query, nameserver, timeout=timeout, max_size=self.max_response_bytes)`. The pinned `dnspython` version does not accept a `max_size` parameter on `dns.query.udp`. Because offline unit tests injected a fake `query_udp` callback, the real `dnspython` call signature was never exercised until live Fargate execution.
- **Fix & regression guard:** Removed the unsupported `max_size` kwarg while preserving EDNS payload capping (`min(self.max_response_bytes, 1232)`), added explicit `import dns.flags` for `TC` bit TCP fallback under the shared scan deadline, kept post-receive `len(response.to_wire()) > self.max_response_bytes` enforcement, and added two offline-safe regression tests (an `inspect.signature` check + real `127.0.0.1` UDP/TCP responder socket tests covering normal UDP, `TC=1` TCP fallback, and `OVERSIZE`). Re-deployed to ECS Fargate rev 6 and verified live `completed` scans with `0` `dns_scan_failure` events. See [`excerpts/backend/dns_resolver_excerpt.py`](../excerpts/backend/dns_resolver_excerpt.py).
