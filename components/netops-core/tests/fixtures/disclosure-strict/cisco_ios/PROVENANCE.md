# Port check fixtures: Cisco IOS (IOSv 15.9(3)M12, IOSvL2 15.2)

Golden files of the strict port check (`tests/test_disclosure_strict_cisco_ios.py`). Captures are the anonymized
`show running-config` fixtures of the Admin component (`components/netops-admin/tests/fixtures/`, provenance
there; secret values were already replaced by `<REDIGOVANO>` before they entered the repository).

| Capture | sha256 |
|---|---|
| `ios_c45/iosvl2/show-running-config__exec.txt` | `c90634b8bc0fd4daf9764be32522eb12a63d8a0aaa1472d9c2823361de033ced` |
| `ios_ios_access_control/iosv/admin-show-running-config__baseline.txt` | `cb13a86c6a9b903ab99f0a3aa7fa262151722c252fac26b1aa4826ae68cf62ff` |
| `ios_ios_switchports/trunk.full.conf` | `d9431b1c3d902e6b1bdc1ce0e2f4b303583ffdba8f368448dffd9f4347e4a54e` |

Per capture `<name>`:

- `<name>.standard.txt`: the 1.0.19 standard redaction, `netops_helper.config_cisco_ios.StreamRedactor((), "all")`
  of this tree (base commit `4e610e94`), the input of the strict projection.
- `<name>.v1017-projection.txt`: the released 1.0.17 allowlist with `projection=True` (hidden indented lines
  keep one leading space before the marker), the expected strict view.
- `<name>.v1017-read.txt`: the released 1.0.17 `config_read` (`projection=False`), the same visible lines.

The release was checked out with `git worktree add ../v1017 v1.0.17` from `ref/v1.0.17.bundle`
(tag object `5791f7d11a9b3e00770ecf516f05bc4c1c4adbcf`, commit `54fb2d102bbb04590448bd44b2ae2deb5fd34648`).
Every capture was fed as one byte string with no known target secrets, on 2026-12-10 in
`python:3.15.2-alpine3.24` (`--network none --read-only`):

```sh
python -B freeze_ios.py v1017 <v1.0.17 worktree> components/netops-admin/tests/fixtures <out> <name>=<capture> ...
python -B freeze_ios.py standard <this tree> components/netops-admin/tests/fixtures <out> <name>=<capture> ...
```

| File | Capture | sha256 |
|---|---|---|
| `ios-iosv-access-baseline.standard.txt` | `ios_ios_access_control/iosv/admin-show-running-config__baseline.txt` | `6e184c479043165269540fb2331df560bdfbb264d16cff9073f2e4399531137c` |
| `ios-iosv-access-baseline.v1017-projection.txt` | `ios_ios_access_control/iosv/admin-show-running-config__baseline.txt` | `501212cca9294236acaec63604e152cc2781e40c370a924ce1522150ed5593c7` |
| `ios-iosv-access-baseline.v1017-read.txt` | `ios_ios_access_control/iosv/admin-show-running-config__baseline.txt` | `2e5c8d7fc98504ed8992a4acad8e9551d13ba1c43718bccd0ec7956dbe299155` |
| `ios-iosvl2-c45.standard.txt` | `ios_c45/iosvl2/show-running-config__exec.txt` | `0d1160f984988f430d63122535a15e62df9062934a1ff985f473c951f7f7e94f` |
| `ios-iosvl2-c45.v1017-projection.txt` | `ios_c45/iosvl2/show-running-config__exec.txt` | `dec01df9028b44325482ac6f12cfb1e2a24cde79e4d01636e9508c105d5aca80` |
| `ios-iosvl2-c45.v1017-read.txt` | `ios_c45/iosvl2/show-running-config__exec.txt` | `edefaee8d3a969582adde4d0e3a3dbd2911c7922eaa878ac32355f218881d2a8` |
| `ios-iosvl2-switchports-trunk.standard.txt` | `ios_ios_switchports/trunk.full.conf` | `56214fb5b70ab9dca2fb7bc5d1b6ea950ecdd791b8b2a7740eea0a30bcaeef62` |
| `ios-iosvl2-switchports-trunk.v1017-projection.txt` | `ios_ios_switchports/trunk.full.conf` | `6d34663002f5461e024be36ad86a82795b998ebe6c9d738bcef322a4dd1e5d24` |
| `ios-iosvl2-switchports-trunk.v1017-read.txt` | `ios_ios_switchports/trunk.full.conf` | `9edd1d87b4fba7856f02645c2771d5d5855f9a28df373aa927529eb50b9e1547` |

`freeze_ios.py`:

```python
"""Freeze IOS/IOS XE configuration redactions for the strict port check.

python -B freeze_ios.py <mode> <source-root> <capture-root> <out-dir> <name>=<capture> ...

mode v1017: the released 1.0.17 allowlist (config_cisco_ios.StreamRedactor, projection=True and False);
mode standard: the 1.0.19 standard redaction (same class in the checked-out tree).
Every capture is fed as one byte string with no known target secrets.
"""
import hashlib
import json
import sys
from pathlib import Path

mode, root, captures, out = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])
sys.path[:0] = [str(root / "components/netops-helper/src"), str(root / "components/netops-core/src"),
                str(root / "src")]
from netops_helper import config_cisco_ios  # noqa: E402

assert Path(config_cisco_ios.__file__).resolve().is_relative_to(root.resolve()), config_cisco_ios.__file__
out.mkdir(parents=True, exist_ok=True)
runs = {"v1017": (("v1017-projection", True), ("v1017-read", False)), "standard": (("standard", False),)}[mode]
report = {}
for item in sys.argv[5:]:
    name, _, relative = item.partition("=")
    raw = (captures / relative).read_bytes()
    report[name] = {"capture": relative, "capture_sha256": hashlib.sha256(raw).hexdigest()}
    for suffix, projection in runs:
        redactor = config_cisco_ios.StreamRedactor((), "all", projection=projection)
        redactor.feed(raw)
        content, _, count = redactor.finish()
        data = b"".join(content.chunks)
        (out / f"{name}.{suffix}.txt").write_bytes(data)
        report[name][suffix] = {"sha256": hashlib.sha256(data).hexdigest(), "hidden_records": count}
print(json.dumps(report, indent=1, sort_keys=True))
```
