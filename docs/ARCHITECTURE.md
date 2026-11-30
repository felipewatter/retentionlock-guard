# Architecture

```mermaid
flowchart TD
 P[Trusted policy and digests] --> V[Strict validation]
 S[Normalized snapshot] --> V
 V --> R[Version eligibility and bucket rules]
 R --> K[Shared key domain exclusion]
 K --> M[Maximum bipartite matching]
 M --> D[Findings and witnesses]
 B[Optional baseline] --> D
 D --> O[JSON or SARIF and exit code]
```

`core.py`: bounded UTF-8 JSON loading, strict schema, normalized data, audit, matching, compare. `cli.py`: argument parsing, trusted time, output and severity threshold. No SDK, network or subprocess in runtime. The CLI prints reports to stdout and validation diagnostics to stderr.

Matching algorithm: one left node per account and one right node per region. An edge exists only if a matching eligible version is observed. Iterate accounts, breadth-first traverse alternating edges, and augment when an unmatched region is reached. Each augmentation increases cardinality by one; absence of an augmenting path means that no greater matching exists for the processed graph. Worst-case O(A × E) edge traversals plus sorting, with bounded input. Domain pairs are de-duplicated. Shared key exclusion is intentionally conservative and is not an exact optimization over three-dimensional constraints.

Rule subjects are tuples (bucket/object/version, object, bucket, or inventory). Findings compare by rule and subject, not rendered messages. Outputs with a fixed `--as-of` and identical evidence are deterministic. See [schema](SCHEMA.md) and [threat model](THREAT_MODEL.md).
