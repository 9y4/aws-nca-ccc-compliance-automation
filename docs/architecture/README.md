# System Architecture

```mermaid
flowchart TD
    A[Security Engineer] --> B[Python Scanner]
    B --> C[AWS Session and STS]
    C --> D[IAM]
    C --> E[S3 Control]
    C --> F[CloudTrail]
    D --> G[Security Findings]
    E --> G
    F --> G
    N[NCA Control Mapping] --> G
    G --> H[JSON Evidence]
    H --> I[SHA3-512 Verification]
    I --> V[Report Schema Validation]
    V --> J[Markdown Report]
    V --> K[Dry Run Remediation]
    L[GitHub Actions] --> M[Unit Tests]
    M -.-> B
```

All assessment operations are read-only.
Remediation plans do not modify AWS resources.
