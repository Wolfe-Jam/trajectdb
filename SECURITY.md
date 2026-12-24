# Security Policy

## Supported Versions

| Version | Security Support |
| --- | --- |
| `1.13.x` | Supported |
| `< 1.13.0` | End of life — upgrade to `1.13.x` |

Security fixes target the current release line in [Cargo.toml](https://github.com/future-agi/trajectdb/blob/main/Cargo.toml) (1.13.x at this revision). Use the latest patch in that line. There is no published backport commitment for older lines.

## Reporting a Vulnerability

Please **do not** file public GitHub issues for security vulnerabilities.

Send a private report to **security@futureagi.com** including:
1. Affected version, deployment mode (single-node, coordinator, S3-primary, PGwire, MCP), and minimal reproducer.
2. Expected vs. observed impact (auth/RBAC/RLS bypass, encryption downgrade, memory/CPU DoS, data loss).

We acknowledge reports within **24 hours**, provide a remediation plan within **72 hours**, and coordinate CVE disclosure once a fix is released.

## Deployment guidance

Review the [security model](https://github.com/future-agi/trajectdb/blob/main/docs/operations/security-model.md) before exposing a listener. A fresh database without authentication allows administrative access. Use explicit read-only roles for reporting, isolate probe ports and test both allowed and denied operations.

See [authentication](https://github.com/future-agi/trajectdb/blob/main/docs/getting-started/authentication.md) and [staged key rotation](https://github.com/future-agi/trajectdb/blob/main/docs/operations/key-management.md). Keep historical keys available for retained backups. Verify the specific release’s build, dependency and provenance records before deploying.
