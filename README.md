# MailSentinel

MailSentinel is a multi-tenant AWS web application that audits domain email security posture
(SPF, DKIM, DMARC, MX, MTA-STS, TLS-RPT, DNSSEC, CAA) over public DNS without sitting in the
mail path or storing email content.

This repository is a public showcase extracted from a private codebase, with the full source
available on request. My daily professional cloud is Microsoft Azure, and I built this project
as a personal hands-on AWS security engineering exercise. It was built with AI coding assistants,
with all design and security decisions reviewed and owned by me.

## Architecture

```mermaid
flowchart LR
  SPA["React SPA"] -->|PKCE S256| Cognito["Cognito (Pre-Token tenant_id)"]
  SPA -->|TLS 1.3| ALB["AWS ALB"]
  ALB --> ECS["ECS Fargate API"]
  ECS -.->|RS256 JWKS| Cognito
  ECS --> DDB["DynamoDB (TENANT#) + KMS CMKs"]
  ECS -->|DNS queries| DNS["Public DNS"]
  OIDC["GitHub OIDC"] -->|ECR digest| ECS
```

## Key security controls

- Cognito PKCE authentication with a fail-closed pre-token trigger injecting `tenant_id` (cross-tenant reads return 404).
- Single-table DynamoDB `TENANT#` partition isolation encrypted with customer-managed KMS keys.
- TLS 1.3 ALB fronting a hardened ECS Fargate container (non-root user, read-only root filesystem, dropped Linux capabilities) and SSRF-guarded DNS resolution.
- Modular Terraform with IAM permission boundaries and keyless GitHub Actions OIDC deployment roles.
- Automated CI security gates running unit and contract tests, Semgrep SAST, Gitleaks, dependency auditing, Checkov IaC checks, and Trivy container scans.

## Bugs caught during live AWS validation

Deploying and testing the stack live in AWS eu-west-3 surfaced two defects that offline tests and static Terraform checks missed:

- Orphan ALB target group and ECS bootstrap deadlock when deploying before custom-domain ACM validation completed, fixed by attaching the ECS service to the load balancer only when an HTTPS listener is present.
- Runtime failure from an unsupported `max_size` keyword argument passed to dnspython's UDP query helper (hidden by unit-test mocks at that boundary), fixed and covered against the real function signature.

## Repository contents

| Path | Description |
| --- | --- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | AWS topology, multi-tenant boundary, IAM permission boundaries, KMS keys, and blast-radius limits |
| [`docs/SECURITY-POSTURE.md`](docs/SECURITY-POSTURE.md) | AppSec controls, sandbox versus production trade-offs, expiring Checkov exceptions, and pre-production gaps |
| [`docs/VALIDATION-RESULTS.md`](docs/VALIDATION-RESULTS.md) | Live AWS validation results in eu-west-3, CI gate outputs, and root-cause notes on both live bugs |
| [`excerpts/`](excerpts/) | Curated Python and Terraform snapshots from the private repository (for review, not standalone) |
| [`screenshots/`](screenshots/) | 3 sanitized live UI screenshots from the deployed console (dashboard, findings, recommendations) |
| [`LICENSE`](LICENSE) | Copyright notice and evaluation-only terms |

## License

Copyright (c) 2026 JUMPO-UX. All rights reserved. See [`LICENSE`](LICENSE).
