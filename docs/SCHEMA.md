# Evidence schema v1

All JSON fields listed below are required, unknown fields rejected. Duplicate members and identities are rejected. UTF-8 only; max 8 MiB per input, 10,000 items per array, nesting limit 32. IDs are opaque normalized ASCII (1–128 chars, starting alphanumeric, followed by alphanumeric, period, underscore, colon or hyphen). No raw S3 keys or credentials. Digests are 64 lowercase hexadecimal characters, not ETags. All timestamps use `YYYY-MM-DDTHH:MM:SSZ` (UTC, year 2000–9900). Null denotes absent where allowed.

## Policy

| Field | Type / meaning |
|---|---|
| schema | integer 1 |
| required_buckets | nonempty unique list of allowed and required bucket IDs |
| objects | nonempty list of `{id, sha256}` unique logical recovery object IDs |
| min_copies | integer 1–100, independent account/region pairs |
| horizon_days | integer 1–3650, remaining recovery window at evaluation |
| max_age_hours | integer 1–8760, snapshot freshness |

## Snapshot

`schema`: 1; `collected_at`: UTC timestamp; `complete`: boolean indicating authoritative coverage for scope; `buckets`, `keys`, `versions`: arrays.

Bucket: `id`, `account`, `region` (normalized IDs); `lock_enabled` boolean; `versioning` enabled/suspended/unknown; `default_mode` COMPLIANCE/GOVERNANCE/NONE/UNKNOWN; `default_days` integer 0–36500 (zero iff NONE or UNKNOWN); `bypass` present/absent/unknown (collector's scoped evidence, not an IAM evaluation).

Key: `id` normalized ID (map common key material/control to same ID); `state` enabled/disabled/pending_deletion/unknown; `deletion_at` UTC timestamp iff pending_deletion, otherwise null. Missing referenced key is a finding, not a validation error.

Version: `object_id`, `bucket`, `version_id` normalized IDs; `latest`, `delete_marker` booleans; `sha256` digest or null for marker; `mode` COMPLIANCE/GOVERNANCE/NONE/UNKNOWN; `retain_until` timestamp iff fixed mode, else null; `legal_hold`, `event_hold` on/off/unknown; `encryption` SSE-S3/SSE-KMS/UNKNOWN/NONE; `key_id` normalized ID iff SSE-KMS, else null. Bucket references must exist. Marker must have NONE mode and encryption, no digest and holds off. Data versions require digest. Version identity is `(bucket, object_id, version_id)`. At most one latest per `(bucket, object_id)`; exactly one if inventory complete. Object IDs must map consistently to a logical backup across copies; version IDs must remain stable across snapshots.

Unsupported provider features must not be mapped to supported states to obtain a pass. Examples are synthetic and historical, use a fixed time for reproduction. Real collection must be independent and authorized; never publish it.
