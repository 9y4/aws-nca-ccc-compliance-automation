# Known Limitations

## AWS Environment

- AWS Free Plan.
- Assessment region: eu-north-1 (Stockholm).
- Advanced Features disabled.
- Temporary credentials.
- Read-only assessment operations.
- Proposed least-privilege policy is not deployed.

## Assessment History

Initial assessments in us-east-1 encountered access
restrictions affecting S3 and CloudTrail.

After switching to the assigned region, eu-north-1,
all five checks returned assessment results without
access-denied or execution errors.

## Assessment Scope

- Five technical security checks.
- Root MFA applicability requires manual review.
- IAM password policy is not applicable without IAM users.
- Missing S3 account-level protection does not prove data exposure.
- Missing CloudTrail trails does not prove absence of all audit logs.
- Remediation is dry-run only.
- SHA3-512 checksums detect modifications but do not authenticate evidence.

## Regulatory Scope

- CCC-1:2020
- ECC-2:2024
- NCS-1:2020

Mappings provide partial or supporting coverage.
Reference currency requires independent verification.

This educational project does not establish regulatory
compliance or Saudi data residency compliance.
