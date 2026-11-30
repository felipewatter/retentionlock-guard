# Rule catalog

All rules apply to normalized evidence only. High is the default gate threshold.

| ID | Severity | Meaning |
|---|---|---|
| RL001 | high | Inventory is incomplete |
| RL002 | critical | Inventory is stale or dated in the future |
| RL003 | critical | Required bucket is missing |
| RL004 | critical | Object Lock or versioning is not enabled |
| RL005 | high | Default retention violates policy |
| RL006 | critical | Required recovery object has no eligible copy |
| RL007 | high | Content digest differs from trusted manifest |
| RL008 | high | Version lacks fixed compliance retention through horizon |
| RL009 | high | Encryption key evidence is missing or unsafe |
| RL010 | high | Copy is outside approved buckets |
| RL011 | medium | Latest version is a delete marker |
| RL012 | high | Insufficient independent account and region copies |
| RL013 | high | Governance bypass exposure declared or unknown |
| RL014 | high | Event hold is present or unknown; unsupported semantics |
| RL015 | high | Evidence for required object is absent |
| RL016 | high | Previously observed protected version is missing |
| RL017 | critical | Observed fixed compliance retention weakened before expiry |
| RL018 | high | Independent recovery capacity decreased |
| RL019 | high | Bucket default retention weakened |
| RL020 | high | Snapshots are out of chronological order |
| RL021 | high | Eligible replicas share a KMS key across domains |

RL016–RL020 are comparison-only. RL011 is a visibility warning, not deletion proof. RL017 reports evidence inconsistent with active fixed Compliance protection; it does not assert AWS permitted the change. RL021 excludes all affected eligible candidates conservatively. RL013 is based on external evidence, not an IAM simulator.
