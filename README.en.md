# RetentionLock Guard

[Português](README.md) · [Architecture](docs/ARCHITECTURE.md) · [Schema](docs/SCHEMA.md) · [Rules](docs/RULES.md) · [Threat model](docs/THREAT_MODEL.md)

Offline AWS S3 fixed Object Lock retention and independent recovery replica auditing. It reads a trusted policy and normalized inventory, not AWS credentials or network traffic. It does not prove recoverability or compliance.

## What it does

The tool checks every required logical object against a trusted declared SHA-256, approved buckets, fixed COMPLIANCE retention through the requested recovery horizon, and encryption key evidence. Governance mode and legal holds alone do not satisfy this deliberately strict policy. Event holds are not modeled and are excluded from eligibility. A latest delete marker is a visibility warning, not proof that historical versions were deleted.

Eligible copies are represented as account/region edges. Maximum bipartite matching counts distinct accounts AND regions. Candidates sharing the same normalized KMS key across multiple eligible domains are conservatively excluded. Default retention, versioning, governance bypass evidence, stale or incomplete inventories and missing objects generate findings. Comparison detects weakened or missing protected versions, reduced default retention and recovery capacity loss. New, persistent and resolved findings are classified at a common trusted time.

## Install and run

Python 3.11+, no runtime dependencies.

```bash
python -m pip install .
retentionlock audit --policy examples/policy.json --snapshot examples/healthy.json --as-of 2026-11-30T13:00:00Z
retentionlock compare --policy examples/policy.json --baseline examples/healthy.json --snapshot examples/regression.json --as-of 2026-11-30T13:00:00Z
python -m unittest discover -s tests -v
```

The synthetic healthy sample passes with two independent copies. The regression sample fails with one independent copy and eight new findings. The simulated shortening of active Compliance retention represents contradictory evidence, not a permitted AWS operation.

Omit `--as-of` for current UTC time; use a trusted clock. Add `--format sarif` to emit location-free SARIF 2.1.0. Exit 0 = no findings at or above threshold, 1 = policy findings, 2 = invalid input/I/O. Default threshold is high; `--fail-on medium` also blocks visibility warnings. Treat exit 2 as a failed gate.

## Scope and trust

The collector and trusted manifest must supply actual content digest evidence, complete version inventory, normalized object identities, account, region and key identities (including related key material), and key state. ETags are not SHA-256. This software cannot authenticate the collector, test restores, validate IAM/KMS policy, or guarantee future key availability. Unknown encryption or event hold state is not accepted for eligible copies. Baseline freshness is evaluated at the same time as the current snapshot; stale baselines cannot establish capacity. Keep production evidence private.

The CI matrix is configured for Linux, Windows and macOS with Python 3.11–3.13; a release job requires all matrix jobs to pass. Remote results must be observed, never presumed. MIT licensed. See [security policy](SECURITY.md), [contributing](CONTRIBUTING.md), [AWS Object Lock docs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) and [AWS considerations](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html).
