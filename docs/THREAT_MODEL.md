# Threat model

Assets: backup contents, retention metadata, KMS accessibility, trusted manifest, evidence, policy and release integrity. Adversaries include compromised backup operators, malicious changes, stale/incomplete collectors, misleading identifiers and corrupted or malformed input. The analyzer addresses observable symptoms, not attacker attribution.

Trust boundaries: policy, clock, collector, digest manifest and CI are external trust roots; snapshots are structurally untrusted. A compromised collector may fabricate `complete`, valid digests or key state; the program cannot detect a consistently forged inventory. Protect and review policy independently, authenticate collection externally, store snapshots in access-controlled storage, and verify real restores periodically.

Controls: strict input shape, bounded reads, duplicate rejection, fixed UTC time, deterministic output, no external commands/network, no extraction or mutation, stable rule IDs, minimum permissions and pinned Actions. Runtime reads only explicitly provided paths; run under an unprivileged account with resource limits for hostile inputs. Identifier normalization reduces accidental leakage but does not anonymize data. Reports may reveal topology; keep them private.

Non-goals: IAM policy/SCP evaluation, proving key usability or future state, legal compliance certification, live monitoring, decryption, deletion, restore, lifecycle/replication evaluation and variable retention. Account and region labels are model proxies, not proof of separate administrators. Multi-region KMS replicas sharing material must be normalized to the same key identity. A retained copy may still be unreadable or corrupt. Do not use a pass as the sole go/no-go for disaster recovery.
