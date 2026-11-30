# Local validation (v1.0.0)

Validated on Linux, Python 3.13.5. 56 unittest cases passed, including subprocess CLI checks, invalid inputs, retention boundaries, key state, duplicate entities, stale/future snapshots, missing data, marker handling and regression classification. The maximum matching algorithm is independently checked for all 512 possible 3×3 bipartite graphs. Coverage.py with branch measurement reported 98% total (326 statements, 6 missed; 168 branches, 6 partial). This is not a penetration test or cloud validation.

Reproduce:

```bash
python -m pip install .
python -m unittest discover -s tests -v
python -m compileall -q src tests scripts
```

The CI workflow is configured for 9 OS/Python combinations. Remote CI and release results remain pending until the repository is created and the workflow executes. Local checks do not establish remote runner availability or permission to publish a release.
