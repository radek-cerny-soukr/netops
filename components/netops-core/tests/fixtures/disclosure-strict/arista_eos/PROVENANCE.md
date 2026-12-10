# Arista EOS strict configuration fixtures

The port check compares the strict projection of standard text with the released 1.0.17
allowlist over the same capture. `manifest.json` records SHA-256 digests of the input
captures and both releases' output files. It records a reason for each refused capture.

## Captures

| File | Source |
|---|---|
| `admin-baseline.txt` | `components/netops-admin/tests/fixtures/eos_4_36_1F/show-running-config__baseline.txt` |
| `auditor-running.txt` | `components/netops-auditor/tests/fixtures/arista-eos-taxonomy/ceos-4.36.1F/show-running-config.txt` |
| `helper-running.txt`, `helper-running-changed.txt`, `helper-startup.txt` | `running.out`, `running-changed.out`, `startup.out` in `components/netops-helper/tests/fixtures/real/arista_eos/eos_config_ceos_4.36.1F/` |
| `synthetic-edges.txt` | Typed policy rules, management, routing, opaque blocks, secret keywords and a URL with a dummy password |
| `synthetic-crlf.txt` | A CRLF capture with a blank line after the terminator |
| `synthetic-missing-end.txt` | A capture truncated before the terminator |
| `synthetic-no-newline.txt` | An EOS terminator without a following newline |

The five captures from existing fixtures are from cEOS 4.36.1F. The Helper captures were
already filtered at collection time and include opaque lines. See the original fixture
directories for the capture and anonymization procedures.

## Frozen output

Run `freeze.py` with Python 3.15.2 against each source tree.

```sh
python -B freeze.py --tree <released-worktree> --release 1.0.17 --out <dir>
python -B freeze.py --tree <standard-tree> --release 1.0.19 --out <dir>
```

- `v1.0.17/` is the output of the released `EosStreamRedactor` with `projection=True`.
  `v1.0.17-record/` uses `projection=False`, the stored configuration record format.
  Both use the detached worktree of tag `v1.0.17` (commit
  `54fb2d102bbb04590448bd44b2ae2deb5fd34648`).
- `standard/` is the 1.0.19 `EosStreamRedactor` output from tree
  `afcf2b41757ae0515fb82e55eb1ad9c4265b257e`, with secret-class masking.

Both runs used an empty target-specific forbidden list and ran on PC-Radek in
`python:3.15.2-alpine3.24@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd`
with `--network none --read-only`. Combine the two JSON objects emitted on stdout
by capture name, with one shared `capture` digest per file, to regenerate the manifest.
