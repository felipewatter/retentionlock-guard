# Security policy

Version 1.0.x is the supported line while actively maintained. Report vulnerabilities privately via GitHub private vulnerability reporting when enabled, or request a private contact through a minimal issue without exploit details or sensitive evidence. Do not include production inventories, credentials, customer data or keys. Include affected version, a synthetic reproducer, expected vs observed behavior and impact. Coordinate disclosure after a fix; no guaranteed response SLA. Do not test against infrastructure without authorization.

This tool is offline and does not change S3 settings, evaluate IAM, or prove compliance/recoverability. See [threat model](docs/THREAT_MODEL.md). Never use an audit pass as the only safety check.
