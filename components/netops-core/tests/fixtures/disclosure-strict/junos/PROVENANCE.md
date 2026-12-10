# Junos strict disclosure fixtures

These are the outputs of the released `v1.0.17` allowlist from commit
`54fb2d102bbb04590448bd44b2ae2deb5fd34648` (tag object `5791f7d11a9b3e00770ecf516f05bc4c1c4adbcf`).
The inputs are the anonymized vJunos-switch 26.2R1.7 captures in
`components/netops-helper/tests/fixtures/real/juniper_junos_els/junos_config_vjunosswitch_26.2R1.7/`.
See that directory's `README.md` and `PROVENANCE-r3.md` for the device commands and capture details.
The inputs at the release tag and in the test tree are byte-identical.

| File | Input SHA-256 | Golden SHA-256 |
| --- | --- | --- |
| `config_display_set_admin.out` | `a67ef185d41154f61de0ee15df79ec8c2e31761c7ca01c177a4e3e60c21e99f9` | `10f3fe316bb7972395500baa6e66c1a1a7ea01e05751dea9a02154043f010110` |
| `compare_rollback_4_admin.out` | `56fdb78cc516439015375018948521a597d0fda59f88544dc64daec5689f33e1` | `56fdb78cc516439015375018948521a597d0fda59f88544dc64daec5689f33e1` |
| `compare_rollback_1_admin.out` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `compare_candidate_description_admin.out` | `eb729a1c7df2b7d9e55e22e07b4c350be1c5ed51a54f959eccb54082ed2294d3` | `eb729a1c7df2b7d9e55e22e07b4c350be1c5ed51a54f959eccb54082ed2294d3` |

The SHA-256 of `v1.0.17.bundle` is `dae381d28cbae2d1f52dc155951a11d165f82698f19e03aae20eaf61fbb3db9b`.
To reproduce the fixtures in a scratch directory with that bundle, save the Python code below as `freeze.py` and run:

```sh
git init --bare release-repo
git --git-dir=release-repo fetch "$PWD/v1.0.17.bundle" refs/tags/v1.0.17:refs/tags/v1.0.17
git --git-dir=release-repo worktree add --detach "$PWD/v1.0.17" v1.0.17
mkdir -p golden
docker run --rm --network none \
  --tmpfs /pytmp:size=2g,mode=1777 -e TMPDIR=/pytmp \
  -e PYTHONPATH=/release/src:/release/components/netops-core/src:/release/components/netops-helper/src \
  -v "$PWD/v1.0.17:/release:ro" -v "$PWD/golden:/golden" -v "$PWD/freeze.py:/freeze.py:ro" \
  -w /release --entrypoint python python:3.15.2-trixie -B /freeze.py
sha256sum v1.0.17.bundle golden/*.out
```

```python
from pathlib import Path

from netops_helper.config_junos_adapter import JunosSetRedactor, compare_lines

captures = Path('components/netops-helper/tests/fixtures/real/juniper_junos_els'
                '/junos_config_vjunosswitch_26.2R1.7')
out = Path('/golden')
name = 'config_display_set_admin.out'
capture = JunosSetRedactor((), 'all')
try:
    capture.feed((captures / name).read_bytes())
    content, _, _ = capture.finish()
    (out / name).write_bytes(content.page(0, content.total)[0].encode())
finally:
    capture.close()

for name in ('compare_rollback_4_admin.out', 'compare_rollback_1_admin.out',
             'compare_candidate_description_admin.out'):
    lines, _ = compare_lines((captures / name).read_text(encoding='utf-8'))
    (out / name).write_bytes(''.join(line + '\n' for line in lines).encode())
```
