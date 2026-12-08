# Fixwell DevSecOps Handbook

[![Build Status]][action-badge] [![License: MIT]][license-badge] [![Docs](https://img.shields.io/badge/docs-available-green)](docs)

## Purpose
This repository contains the infrastructure-as-code, CI/CD pipelines, and documentation that enforce the DevSecOps standards for the Fixwell project. It is the single source of truth for **DSO-01** (GitHub organization repo rules), **DSO-02** (OIDC AWS Authentication), **DSO-03** (Reusable Security Workflows), **DSO-04** (Terraform Pipeline), and all future DevSecOps tickets.

## Scope
- **In-scope:** DSO-01, DSO-02, DSO-03, DSO-04, related Terraform modules, GitHub Actions, security scanning tools, AWS infrastructure.
- **Out-of-scope:** Application code (APP track), end-user UI, marketing assets.

## Architecture Diagram
![High-level architecture](docs/architecture.png)

## Prerequisites
- AWS account with Free Tier enabled
- Terraform ≥ 1.5
- Git ≥ 2.30
- AWS CLI configured with the `builder` IAM role
- Access to the **Sentinel-fixwell** GitHub organization

## Setup & Local Development
```bash
# 1️⃣ Clone the repo
git clone https://github.com/Sentinel-fixwell/Devsecops-fixwell.git
cd Devsecops-fixwell

# 2️⃣ Create a feature branch
git checkout -b dso-<ticket-id>

# 3️⃣ Initialise Terraform
terraform init
```

## Workflow (Ticket-by-Ticket Loop)
1. **Pick a ticket** – ensure all "Needs" are merged.
2. **Three-line plan** – post on the issue.
3. **Branch** – `git switch -c dso-<ticket-id>-<short-name>`.
4. **Small, signed commits** – run `terraform fmt`, `terraform validate`, `terraform plan`.
5. **PR** – include threat, proof, blast radius; keep < 400 lines.
6. **CI gates** – All workflows must pass: dso-01.yml → self-scan.yml → dependency-check.yml → code-scan.yml → PR comment with plan.
7. **30-minute break-it test** – teammate attempts to bypass a control; logs go in the PR.
8. **Merge** – squash-merge after approvals.
9. **Verify** – run post-merge checks (e.g., `aws cloudtrail validate`, `aws s3api head-bucket`).

## CI/CD Pipeline (GitHub Actions)

| Workflow File | Jobs | Scanners |
|---------------|------|----------|
| `.github/workflows/dso-01.yml` | lint-and-plan, gitleaks | Terraform 1.15.8, Gitleaks 8.30.1 |
| `.github/workflows/self-scan.yml` | self-scans | Trivy FS 0.68.2, Yamllint, Markdownlint, TruffleHog |
| `.github/workflows/dependency-check.yml` | dependency-scans | Checkov 3.4.14, Dependency-Check, Trivy Image |
| `.github/workflows/code-scan.yml` | code-scans | Semgrep 1.146.0, CodeQL |

**All actions are SHA-pinned for supply-chain security.**
**All scanners emit SARIF reports to GitHub Code Scanning.**
**Artifact retention: 7 days.**

---

### Job Details

**`dso-01.yml` – Infrastructure Foundation (fail-fast)**
- Terraform fmt → init → validate → plan
- Gitleaks secret detection (runs first to fail fast on leaked credentials)

**`self-scan.yml` – Repository Hygiene**
- Trivy filesystem vulnerability scan
- Yamllint for workflow YAML syntax
- Markdownlint for documentation formatting
- TruffleHog for git history secret detection

**`dependency-check.yml` – Supply Chain Security**
- Checkov for Terraform policy compliance
- Dependency-Check for library CVE scanning
- Trivy Image for container image vulnerabilities

**`code-scan.yml` – Application SAST**
- Semgrep for insecure code patterns
- CodeQL for static analysis

---

## DSO-01: GitHub Org Repo Rules & CODEOWNERS

**Objective:** Establish repository governance standards for the Fixwell project.

### DSO-01 Components
- **Branch Protection:** Required reviews (≥ 1), required status checks, no force-pushes, no deletions
- **CODEOWNERS:** Maps `@enofei` as code owner for all paths
- **PR Template:** Enforces CI checklist, signed commits, ticket references
- **Workflows:** Four SHA-pinned security scanning workflows

### DSO-01 Files
- `.github/CODEOWNERS` – Code ownership mapping
- `.github/pull_request_template.md` – PR checklist and standards
- `.github/workflows/dso-01.yml` – Terraform lint/plan + Gitleaks
- `.github/workflows/self-scan.yml` – Trivy FS + Yamllint + Markdownlint + TruffleHog
- `.github/workflows/dependency-check.yml` – Checkov + Dependency-Check + Trivy Image
- `.github/workflows/code-scan.yml` – Semgrep + CodeQL

### DSO-01 Acceptance Criteria
- `main` branch protected with required reviews and status checks
- `CODEOWNERS` correctly maps `@enofei` as code owner
- PR template enforces CI workflows and signed commits
- All changes pass CI pipeline on `dso-01-clean` branch

---

## DSO-02: OIDC AWS Authentication

**Objective:** Replace static AWS credentials with GitHub Actions OIDC federation.

### DSO-02 Components
- **OIDC Provider:** `token.actions.githubusercontent.com` (ARN: `arn:aws:iam::610287663715:oidc-provider/token.actions.githubusercontent.com`)
- **IAM Role:** `GitHubActions-DevsecopsFixwell`
- **Trust Policy:** Immutable subject format (`repo:195695112@1482602789:ref:refs/heads/main`)
- **Permissions Policy:** Least-privilege scoped to S3 bucket (`sentinel-fixwell-dso-02`) and CloudFormation stacks (`DSO-02-Stack`)

### DSO-02 Files
- `aws/trust-policy.json` – Trust relationship with OIDC provider
- `aws/permissions-policy.json` – Least-privilege permissions
- `iam_role.tf`, `aws_iam_policy.tf`, `aws_iam_role_policy_attachment.tf` – Terraform IaC
- `DSO-02_Security_Report.md` – Security verification report

---

## DSO-03: Reusable Security Workflows

**Objective:** Create reusable GitHub Actions workflows that enforce DevSecOps standards across all Fixwell repositories, eliminating duplication and centralizing security scanning configuration.

### DSO-03 Deliverables
- **12 reusable workflow templates** for security scanning
- **Caller workflow** (`dso-03-security.yml`) that orchestrates all scanners
- **Policy gate** with graduated enforcement (warn → enforce-critical → enforce-full)
- **OPA policy bundle** for centralized policy evaluation
- **Cross-repo template** allowing one-line adoption

### DSO-03 Components

#### 1. Reusable Workflow Templates (12 files in `.github/workflows/`)
- `terraform-scan.yml` – Terraform fmt/validate/plan + Gitleaks
- `iac-policy-scan.yml` – Checkov (TF, K8s, CFN) + OPA policies
- `secrets-scan.yml` – Gitleaks + TruffleHog
- `sast-scan.yml` – Semgrep + CodeQL
- `container-scan.yml` – Trivy Image + Dependency-Check + cosign
- `filesystem-scan.yml` – Trivy FS
- `yaml-lint.yml` – Yamllint
- `markdown-lint.yml` – Markdownlint
- `dependency-review.yml` – GitHub Dependency Review
- `license-scan.yml` – License compliance
- `sbom-generate.yml` – SBOM generation (Syft + cosign)
- `policy-gate.yml` – OPA policy evaluation gate

#### 2. Caller Workflow (`.github/workflows/dso-03-security.yml`)
- Orchestrates all 12 reusable workflows in parallel
- Determines enforcement level based on branch context
- Consolidates SARIF files and metrics from all scans
- Runs policy gate after all scans complete
- CI verified green (GitHub Actions run 47959031002)
- PR #4: <https://github.com/enofei/Devsecops-fixwell/pull/4>

#### 3. Policy Gate with Graduated Enforcement

- **Warn mode** (dso-*, dev/*, feature/*, test/*, chore/*, chore+security, bugfix/*, audit/*)
  - Annotates PR with violations
  - Never fails pipeline
- **Enforce-Critical mode** (main, release/*, hotfix/*, production/*, prod/*, prod-*, env.prod, uat, preprod)
  - Fails pipeline ONLY on CRITICAL findings
- **Enforce-Full mode** (all other branches/staging)
  - Fails pipeline on HIGH + CRITICAL findings
  - Also blocks on MEDIUM for hardened environments
  - Recommended: enable for staging/environments

**Action Version Pinning:** All `actions/upload-artifact`, `actions/download-artifact`, and `actions/dependency-review-action` usages pinned to immutable commit SHAs in `.github/actions/versions.yml`.

#### 4. OPA Policy Bundle (`.github/policies/`)
- Centralized policy evaluation rules (Rego)
- Libraries: `lib/enforcement.rego`, `lib/sarif.rego`, `lib/github.rego`
- Main entry: `main.rego`
- Data files: `data/approved-base-images.json`, `data/approved-licenses.json`, `data/severity-thresholds.json`, `data/enforcement-levels.json`
- Terraform: `terraform/deny-critical.rego`, `terraform/deny-high.rego`, `terraform/deny-high-main.rego`, `terraform/drift-detection.rego`, `terraform/naming-standards.rego`, `terraform/required-tags.rego`
- Container: `container/critical-cve.rego`, `container/high-cve.rego`, `container/high-cve-warn.rego`, `container/base-image.rego`, `container/cosign-verify.rego`, `container/sbom-present.rego`, `container/image-review.rego`
- Secrets: `secrets/no-secrets.rego`, `secrets/gitleaks-threshold.rego`
- SAST: `sast/critical-sast.rego`, `sast/high-sast.rego`, `sast/owasp-top10.rego`
- Portal: `portal-idor.rego`

#### 5. Cross-Repo Template (`.github/workflow-templates/dso-security.yml`)
- One-workflow adoption for new repositories
- References master repo's reusable workflows

### DSO-03 Scope
- Reusable workflow templates for security scanning
- Standardized scanner configurations (Checkov, Semgrep, Trivy, etc.)
- Shared SARIF upload and artifact retention policies
- Centralized SHA-pinning management

### DSO-03 Dependencies
- Requires DSO-01 (workflow structure) and DSO-02 (OIDC for AWS scans)

---

## DSO-03 Usage Guide

### Quick Start

#### Option A: Use Cross-Repo Template (Recommended for new repos)
```yaml
# .github/workflows/dso-security.yml
name: DSO Security Scans
on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

env:
  ALLOW_HIGH: false  # Set to true if you want to allow HIGH vulnerabilities

jobs:
  security:
    uses: enofei/Devsecops-fixwell/.github/workflows/dso-03-security.yml@main
    with:
      ALLOW_HIGH: ${{ vars.ALLOW_HIGH || false }}
```

#### Option B: Inline Reusable Calls
```yaml
# Copy reusable workflows from Devsecops-fixwell to your repo
name: DSO Security Scans
on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]
jobs:
  terraform-scan:
    uses: ./.github/workflows/terraform-scan.yml
    with:
      sarif-category: "terraform"
      scan-path: "."
  # ... add other reusable workflow calls
```

### Branch Enforcement Mapping

| Branch Pattern | Enforcement Level | Blocks |
|----------------|-------------------|--------|
| `main`, `release/*`, `hotfix/*` | `enforce-critical` | CRITICAL only |
| `dso-*`, `dev/*`, `feature/*`, `test/*`, `chore/*` | `warn` | None (annotations only) |
| `production/*`, `prod/*` | `enforce-full` | HIGH + CRITICAL |
| Other (default) | `enforce-full` | HIGH + CRITICAL |

  (empty)
### Policy Gate Flow

```
All Scanner Jobs (Parallel) →

Determine Enforcement Level →

Policy Gate (OPA Eval) →

Annotate PR or Fail Pipeline →

Consolidate Artifacts →

Final Status Check (branch protection)
```

### Enforcement Level Details

| Level | Branches | Fails On | Use Case |
|-------|----------|----------|----------|
| **warn** | `dso-*`, `dev/*`, `feature/*`, `test/*`, `chore/*` | Never (annotations only) | Development/test branches |
| **enforce-critical** | `main`, `release/*`, `hotfix/*`, `production/*` | CRITICAL only | Protected branches |
| **enforce-full** | `production/*`, `prod/*`, default | HIGH + CRITICAL | Production deployments |

---

## DSO-04: Terraform Pipeline (Planned)

**Objective:** Implement end-to-end Terraform CI/CD pipeline with policy gates.

### DSO-04 Scope
- Terraform plan/apply workflow with OIDC authentication
- Policy-as-code gates (Checkov, OPA)
- Drift detection and remediation
- State file locking and encryption
- Multi-environment deployment (dev/staging/prod)

### DSO-04 Dependencies
- Requires DSO-02 (OIDC role for AWS access)

---

## Security Scans Reference

| Scan Type | Tool | Version | SHA-Pinned | Purpose |
|-----------|------|---------|------------|---------|
| Secrets | Gitleaks | 8.30.1 | Binary SHA | Detect leaked secrets |
| IaC Policy | Checkov | 3.4.14 | Tag commit SHA | Terraform policy compliance |
| Code SAST | Semgrep | 1.146.0 | Tag commit SHA | Insecure code patterns |
| Filesystem | Trivy | 0.68.2 | Binary SHA | FS vulnerabilities |
| Container | Trivy Image | 0.68.2 | Binary SHA | Container image vulnerabilities |
| CI YAML | Yamllint | Latest | – | Workflow YAML syntax |
| Docs | Markdownlint | Latest | – | Markdown formatting |
| Git History | TruffleHog | 3.67.0 | – | Secrets in commit history |
| Cloud CIS | Prowler (optional) | – | – | AWS CIS benchmark audit |

---

## Break-It Test (30 min)
A teammate is given 30 minutes to try to bypass a security control (e.g., attempt IDOR, inject a malicious payload). Findings are logged in the PR.

## Contributing
- Fork the repo → create a branch → make signed commits → open a PR.
- At least **two** real reviews (not just "LGTM").
- All CI checks must pass before merging.

## License
MIT License – see `LICENSE` file.

## Contact
Maintainer: **Enofe** (GitHub: @enofei)

*Last updated: 2026-12-04*
*Owner: @enofei (Enofe)*