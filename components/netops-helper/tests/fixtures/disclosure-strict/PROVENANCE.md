# Network-fact canaries of configuration reads in NetOps 1.0.17

`fact-canaries-1.0.17.json` records, for every case of `tests/fact_canaries_config.py`, which facts the answer of the
released 1.0.17 configuration read held (`shown`) and which it hid (`hidden`), with the SHA-256 of that answer.
`test_disclosure_strict_canaries.py` checks that every fact 1.0.17 showed stays visible in the strict view of the
current standard read.

The file was written on 2026-12-10 by `tests/support/freeze_fact_canaries_1_0_17.py` on a lab test machine
(engine test image of this tree, `release/engine-regression.Dockerfile`, Python 3.15.2, `--network none`) with the
sources of tag `v1.0.17` (tag object `5791f7d11a9b3e00770ecf516f05bc4c1c4adbcf`, commit
`54fb2d102bbb04590448bd44b2ae2deb5fd34648`) first on the path:

```sh
git archive v1.0.17 src components/netops-core/src components/netops-helper/src | tar -x -C /v17
PYTHONPATH=/v17/src:/v17/components/netops-core/src:/v17/components/netops-helper/src \
    python -B components/netops-helper/tests/support/freeze_fact_canaries_1_0_17.py --release 1.0.17 \
    fact-canaries-1.0.17.json
```

The script refuses to run when the path holds another release.  The `helper` field was set to the placeholder
`<v1.0.17>/…` afterwards (the container path is not part of the result).  Every value is synthetic.

SHA-256 of `fact-canaries-1.0.17.json`: `5495e5d696021dd93dd37edfa6e7c49a18229aa8de11e2147654aaff3d11f976`
