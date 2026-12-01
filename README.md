# AWS Cloud Security & NCA Compliance Automation | Saudi Arabia 🇸🇦

**Developed by Eng Salah**

[![Security Scanner CI](https://github.com/9y4/aws-nca-ccc-compliance-automation/actions/workflows/ci.yml/badge.svg)](https://github.com/9y4/aws-nca-ccc-compliance-automation/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/Python-3.14-blue)
![AWS](https://img.shields.io/badge/AWS-Cloud_Security-FF9900)
![NCA](https://img.shields.io/badge/Saudi_NCA-CCC%20%7C%20ECC%20%7C%20NCS-006C35)
![Tests](https://img.shields.io/badge/Local_Tests-100_Passed-brightgreen)
![Security](https://img.shields.io/badge/Security-Read_Only-blue)
![Remediation](https://img.shields.io/badge/Remediation-Dry_Run-orange)
![Integrity](https://img.shields.io/badge/Integrity-SHA3--512-purple)

## Project Overview

An AWS cloud security assessment and compliance automation
project focused on selected cybersecurity controls issued by
Saudi Arabia's National Cybersecurity Authority (NCA).

I developed this project to gain hands-on experience in cloud
security engineering, Governance, Risk and Compliance (GRC),
security automation, and regulatory control assessment.

The project demonstrates how Python and AWS APIs can be used
to identify security configuration gaps, collect evidence,
map findings to regulatory controls, and generate safe
remediation plans.

## Key Features

- Automated AWS security assessments.
- Saudi NCA CCC and ECC control mapping.
- NCS-referenced SHA3-512 evidence integrity.
- IAM and root account security assessment.
- Amazon S3 public access assessment.
- AWS CloudTrail logging assessment.
- JSON evidence collection.
- Assessment report schema validation.
- Markdown security reporting.
- Automated dry-run remediation planning.
- Proposed least-privilege IAM policy.
- GitHub Actions continuous integration workflow.
- 100 passing local unit tests.
- Python dependency vulnerability assessment.

## System Architecture

```mermaid
flowchart TD
    A[Security Engineer] --> B[Python Compliance Scanner]
    B --> C[AWS Session and STS]

    C --> D[AWS IAM]
    C --> E[Amazon S3 Control]
    C --> F[AWS CloudTrail]

    D --> G[Security Findings]
    E --> G
    F --> G

    N[Saudi NCA Control Mapping] --> G

    G --> H[JSON Evidence Collection]
    H --> I[SHA3-512 Integrity Verification]
    I --> V[Report Schema Validation]

    V --> J[Security Assessment Report]
    V --> K[Dry Run Remediation Plan]

    L[GitHub Actions CI] --> M[Automated Unit Tests]
    M -.-> B
```

Detailed architecture:
[System Architecture](docs/architecture/README.md)

## Technology Stack

| Technology | Purpose |
|---|---|
| AWS IAM | Identity and access assessment |
| AWS STS | Identity verification |
| Amazon S3 | Public access configuration assessment |
| AWS CloudTrail | Security logging assessment |
| Python | Security automation |
| Boto3 | AWS SDK integration |
| AWS CLI | AWS authentication and validation |
| SHA3-512 | Evidence integrity verification |
| Pytest | Automated security testing |
| GitHub Actions | Continuous integration |
| Kali Linux | Development and testing |

## Saudi NCA Regulatory Mapping

The project references the following Saudi cybersecurity
frameworks:

| Framework | Reference Version |
|---|---|
| Cloud Cybersecurity Controls | CCC-1:2020 |
| Essential Cybersecurity Controls | ECC-2:2024 |
| National Cryptographic Standards | NCS-1:2020 |

The assessment focuses on selected Cloud Service Tenant (CST)
requirements.

| Check ID | Security Assessment | NCA Reference | Coverage |
|---|---|---|---|
| IAM-001 | Root Account MFA | CCC 2-2-T-1-4 | Partial |
| IAM-002 | Root Programmatic Credentials | CCC 2-2-T-1-1 | Partial |
| IAM-003 | IAM Password Minimum Length | ECC 2.2.3.1 | Supporting |
| S3-001 | Account Public Access Block | ECC 2-7-2 | Supporting |
| LOG-001 | Multi-Region CloudTrail Logging | CCC 2-11-T-1-1 | Partial |

Full mapping:
[NCA Control Mapping](controls/nca_mapping.json)

The mappings are educational interpretations, not official
NCA-approved mappings. Reference currency requires independent
verification.

Official authority: https://nca.gov.sa/

## Live AWS Assessment Results

**Assessment Date:** December 1, 2026

**AWS Region:** eu-north-1 (Stockholm)

**Environment:** AWS Free Plan

| Metric | Result |
|---|---:|
| Security Checks | 5 |
| Passed | 1 |
| Failed Baseline Checks | 2 |
| Manual Review | 1 |
| Not Applicable | 1 |
| Access Denied | 0 |
| Execution Errors | 0 |
| Proposed Remediation Actions | 2 |
| AWS Changes Applied | 0 |
| Passing Local Unit Tests | 100 |

### Detailed Findings

| Security Check | Status |
|---|---|
| Root Account MFA | MANUAL_REVIEW |
| Root Programmatic Credentials | PASS |
| IAM Password Policy | NOT_APPLICABLE |
| S3 Account Public Access Block | FAIL |
| Multi-Region CloudTrail Logging | FAIL |

The failed checks represent technical configuration gaps
against the project's security baselines.

They do not independently establish regulatory non-compliance
or actual public data exposure.

## Live Project Demonstration

### Security Assessment Report

Real assessment results collected through AWS APIs.

![AWS NCA Cloud Security Assessment Report](docs/screenshots/06-compliance-report.png)

### Automated Remediation - Dry Run

Two corrective actions proposed without modifying AWS
resources.

![AWS Security Automated Remediation Dry Run](docs/screenshots/07-remediation-dry-run.png)

### Automated Security Testing

Local validation of assessment logic, evidence integrity,
report validation, permissions, and remediation safety.

![Python Cloud Security 100 Unit Tests Passed](docs/screenshots/05-unit-tests.png)

## AWS Console Evidence

Supporting screenshots from the live assessment environment.

| AWS Service | Supporting Evidence |
|---|---|
| IAM Roles | [View Screenshot](docs/screenshots/01-iam-roles.png) |
| IAM Users | [View Screenshot](docs/screenshots/02-iam-users.png) |
| Amazon S3 | [View Screenshot](docs/screenshots/03-s3-inventory.png) |
| AWS CloudTrail | [View Screenshot](docs/screenshots/04-cloudtrail.png) |

The AWS environment intentionally contains minimal resources.
No resources were created solely for demonstration purposes.

## Installation

### Prerequisites

- Python 3.14
- AWS CLI v2
- Git
- Authorized AWS account access

Run from the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## AWS Authentication

Configure an authorized AWS CLI profile using temporary
credentials where possible.

The lab used AWS CLI login authentication:

```bash
aws login --profile nca-ccc --region eu-north-1
```

Validate connectivity:

```bash
python -m src.core.aws_session \
    --profile nca-ccc \
    --region eu-north-1
```

Use the authentication method and region appropriate for
your own AWS environment.

## Usage

### Run Security Assessment

```bash
python -m src.scanner \
    --profile nca-ccc \
    --region eu-north-1 \
    --save-evidence
```

### Generate Security Report

```bash
latest=$(find evidence/raw -name '*.json' | sort | tail -n 1)

python -m src.reporting "$latest"
```

### Generate Remediation Plan

```bash
python -m src.remediation "$latest"
```

Remediation is planning-only. No AWS configuration changes
are executed.

## Evidence Integrity

Assessment evidence is stored locally in JSON format with
SHA3-512 checksum files.

The reporting and remediation tools verify the evidence
payload and validate its structure before processing.

Raw assessment evidence is excluded from Git.

Local checksums detect modifications but do not establish
evidence authenticity or provide tamper-proof storage.

## Security Design

- No hardcoded AWS credentials.
- Root identity rejection.
- Temporary credentials used during live testing.
- Read-only AWS assessment operations.
- Private local evidence storage.
- Cryptographic evidence integrity verification.
- Report schema validation.
- No AWS credentials required for CI tests.
- Remediation planning without resource modifications.

### Least Privilege

[Proposed Scanner IAM Policy](policies/scanner-readonly.json)

The policy defines the read-only API permissions needed
by the assessment engine.

The live lab used an existing broadly privileged temporary
role. The proposed least-privilege policy has not yet been
deployed or validated against live AWS permissions.

## Testing and Quality Assurance

```bash
python -m compileall -q src tests
python -m pytest tests/ -q
python -m pip check
```

Latest local validation:

- 100 passing unit tests.
- Successful Python compilation.
- No broken Python dependencies.
- No known vulnerabilities reported by pip-audit
  for the assessed requirements.

Dependency vulnerability scanning:

```bash
python -m pip install pip-audit
python -m pip_audit -r requirements.txt
```

## Continuous Integration

The GitHub Actions workflow performs dependency installation,
Python compilation, dependency validation, and automated tests.

[CI Workflow](.github/workflows/ci.yml)

The workflow has been successfully validated on GitHub Actions.

## Repository Structure

```text
.
├── .github/workflows/
├── controls/
│   └── nca_mapping.json
├── docs/
│   ├── architecture/
│   ├── screenshots/
│   └── limitations.md
├── policies/
│   └── scanner-readonly.json
├── src/
│   ├── checks/
│   ├── core/
│   ├── scanner.py
│   ├── reporting.py
│   └── remediation.py
├── tests/
├── requirements.txt
├── .gitignore
└── README.md
```

## Engineering Lessons

- Distinguishing access restrictions from security failures.
- Validating AWS regional service availability.
- Mapping technical findings to regulatory requirements.
- Protecting assessment evidence integrity.
- Designing safe remediation workflows.
- Testing security automation without live AWS credentials.
- Applying least-privilege design principles.

## Limitations

See [Known Limitations](docs/limitations.md).

This is an educational cloud security engineering project,
not an official NCA compliance certification or a production
compliance platform.

The AWS environment is located in Stockholm and does not
establish Saudi data residency compliance.

## Future Development

- Expanded AWS security control coverage.
- Approval-based remediation execution.
- Event-driven cloud incident response.
- Automated threat detection and remediation.
- Integration with additional cloud security services.

## Author

**Eng Salah**

Cloud Security | Cybersecurity | GRC | DevSecOps |
Compliance Automation

Saudi Arabia 🇸🇦
