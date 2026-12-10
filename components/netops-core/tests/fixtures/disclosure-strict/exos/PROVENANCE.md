# ExtremeXOS strict port fixtures

The inputs are the anonymized `show configuration` replays from Helper's
[`switch-config-20261118`](../../../../../netops-helper/tests/fixtures/real/exos/switch-config-20261118/PROVENANCE.md)
fixtures. They come from an EXOS-VM (33.6.1.14) and an X440G2-12p-10G4
(33.7.1.6-patch1-11). Helper's port test replays the same bytes through the
standard configuration read and checks every line against these golden files.

The golden files were produced on PC-Radek with Python 3.15.2, using the
unchanged EXOS `StreamRedactor` from tag `v1.0.17` (tag object
`5791f7d11a9b3e00770ecf516f05bc4c1c4adbcf`, commit
`54fb2d102bbb04590448bd44b2ae2deb5fd34648`). There are no additional
forbidden values in the anonymized inputs. Run from the repository root in an
environment with the NetOps dependencies installed:

```sh
git fetch ref/v1.0.17.bundle refs/tags/v1.0.17:refs/tags/v1.0.17
git worktree add --detach ../v1.0.17 v1.0.17
export PYTHONPATH=../v1.0.17/src:../v1.0.17/components/netops-core/src:../v1.0.17/components/netops-helper/src
captures=components/netops-helper/tests/fixtures/real/exos/switch-config-20261118
mkdir -p goldens
python -B - "$captures/vm-running.out" "$captures/x440-running.out" <<'PY'
import sys
from pathlib import Path

from netops_helper.config_exos import StreamRedactor

assert sys.version_info[:3] == (3, 15, 2)
for source in map(Path, sys.argv[1:]):
    redactor = StreamRedactor((), 'all')
    with source.open('rb') as capture:
        while data := capture.read(4096):
            redactor.feed(data)
    content, _, _ = redactor.finish()
    target = Path('goldens') / f'{source.stem}.strict'
    target.write_bytes(b''.join(content.lines()))
PY
sha256sum "$captures/vm-running.out" "$captures/x440-running.out" goldens/*.strict
```

| File | SHA-256 |
| --- | --- |
| `vm-running.out` | `025b1b8f86dcc93879fda330df1f700e560c5ede8b537e6e93cc2dc6292e3d92` |
| `x440-running.out` | `a50756a687ea0f5fdc30aa0626d0186517f6f62eae57a5768ac297810a229813` |
| `vm-running.strict` | `2e21f4c5acb27c5f75a09b029133d2b8ce7c29bd6c6c53246a518d795772af0c` |
| `x440-running.strict` | `c26c917dc849f20dcdf8533c7072d8adb7be664d259b730228592053b3569d46` |
