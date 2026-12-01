# AWS Network & Cloud Security Compliance Scanner (NCA) 🇸🇦



## Overview

A Python-based AWS security scanner focused on network security
and selected Saudi NCA cybersecurity controls (ECC and CCC).

The scanner uses Boto3 and read-only IAM permissions
to generate JSON security assessment reports.

## Security Checks

| Check | NCA Reference |
|---|---|
| Public SSH/RDP Ports | ECC 2.5.3.5 |
| VPC Flow Logs | ECC 2.12.3.1 / CCC 2-11-T-1-1 |
| S3 Public Access Block | ECC 2-7-2 |
| Multi-Region CloudTrail | CCC 2-11-T-1-1 |

## Live Assessment

Region: eu-north-1 (Stockholm)

| Check | Result |
|---|---|
| Public Management Ports | PASS |
| VPC Flow Logs | FAIL |
| S3 Public Access Block | FAIL |
| Multi-Region CloudTrail | FAIL |

- Total checks: 4
- Passed: 1
- Failed: 3
- Access denied: 0
- Execution errors: 0

## Practical Network Security Test

An isolated security group was created without attaching
it to an EC2 instance.

| Scenario | Result |
|---|---|
| Public SSH TCP 22 enabled | FAIL |
| Public SSH rule removed | PASS |
| Test security group deleted | SUCCESS |

## Least Privilege

A dedicated IAM role was created with six read-only
permissions and tested using temporary credentials.

Both IAM policy simulation and live assessment succeeded.

[IAM Policy](iam_policy.json)

## Installation

    pip install -r requirements.txt

## Usage

Configure an authorized AWS profile using the supplied IAM policy.

    python scanner.py --profile nca-ccc-readonly --region eu-north-1

## Limitations

- Network assessment covers one AWS region.
- Public ingress rules do not prove actual reachability.
- Flow Logs configuration does not prove log delivery.
- Missing S3 protection does not prove data exposure.
- CloudTrail checks do not verify retention or event coverage.
- NCA mappings are partial or supporting, not certification.

## References

- NCA ECC-2:2024
- NCA CCC-1:2020
- https://nca.gov.sa/

## Author

**Eng Salah**

Network Engineering | Cloud Security | Cybersecurity

Saudi Arabia 🇸🇦
