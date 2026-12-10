# Port check fixtures: Cisco IOS XE (IOL XE / IOL-L2 XE 17.18.2)

Golden files of the strict port check (`tests/test_disclosure_strict_cisco_ios.py`). Captures are the anonymized
`show running-config` fixtures of the Admin component (`components/netops-admin/tests/fixtures/`, provenance
there; secret values were already replaced by `<REDIGOVANO>` before they entered the repository).

| Capture | sha256 |
|---|---|
| `ios_c45/iolxe-l2/show-running-config__exec.txt` | `726bac5b898c75070ec7eef22f0041aaa5206bf327334e8925d55295b7e46f29` |
| `ios_ios_access_control/iolxe/admin-show-running-config__baseline.txt` | `14dcff63f56928c2d1a7cfeb1696c23b5367dc02597f18f1daa81db09375d711` |
| `ios_xe_switchports/trunk.full.conf` | `c8bfc803bf7f4a9cedd9a3501c9f64a8dd171d452c98dd4550af47d38683ca1b` |
| `iosxe_xe_access_control/admin-show-running-config__baseline.txt` | `8e0c5ed992645f0b28b1e789cd0929f0ebd3e33381648996288d447a0374ef87` |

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
| `xe-access-control-baseline.standard.txt` | `iosxe_xe_access_control/admin-show-running-config__baseline.txt` | `76b97e9cbae16e3b853f12792983342e5d2bb1934e2e5ff68dfea99e4887ef14` |
| `xe-access-control-baseline.v1017-projection.txt` | `iosxe_xe_access_control/admin-show-running-config__baseline.txt` | `9b4203ccd908942046d6e9c5e80cefe1ea35d65ff2aa3cf366a668a43b656731` |
| `xe-access-control-baseline.v1017-read.txt` | `iosxe_xe_access_control/admin-show-running-config__baseline.txt` | `beab0c1ea9d2610ca8b231bba12d33e0da67c117b0e5abb40a7533a33d926287` |
| `xe-iolxe-access-baseline.standard.txt` | `ios_ios_access_control/iolxe/admin-show-running-config__baseline.txt` | `9629ca61715688acbdddb512ddd886d6119c03e259699de02dbab3a7353fd8a5` |
| `xe-iolxe-access-baseline.v1017-projection.txt` | `ios_ios_access_control/iolxe/admin-show-running-config__baseline.txt` | `4841a2c915680e28233b79927638a38c8c48f3cbbc2cc5232ee15ed091e14ae2` |
| `xe-iolxe-access-baseline.v1017-read.txt` | `ios_ios_access_control/iolxe/admin-show-running-config__baseline.txt` | `3e8ecc6b55b0df6fdb269842ce6e2684b14c1579da346aff33021030dbb0464e` |
| `xe-iolxe-l2-c45.standard.txt` | `ios_c45/iolxe-l2/show-running-config__exec.txt` | `4dd0d61c25e8ecc2ce0f11f5fc4818662d3970eb38202ebef6538f3dafb64c86` |
| `xe-iolxe-l2-c45.v1017-projection.txt` | `ios_c45/iolxe-l2/show-running-config__exec.txt` | `e2ae9f8ecf699333d8d8b62363dd19d9ae60541930b002d0147723e715158a0c` |
| `xe-iolxe-l2-c45.v1017-read.txt` | `ios_c45/iolxe-l2/show-running-config__exec.txt` | `4a5d490bf7a876d38bd2400feb8169fbbd57e70352e3e423ed9f1b37d6de22e5` |
| `xe-switchports-trunk.standard.txt` | `ios_xe_switchports/trunk.full.conf` | `43c8730b251ab902622fdba3042f93f06607b7d391edfda05ca7680996762943` |
| `xe-switchports-trunk.v1017-projection.txt` | `ios_xe_switchports/trunk.full.conf` | `82f4177cfaf375ba1fa265485e837c9b1dfe0f796482d3de3b85670b58b55ee6` |
| `xe-switchports-trunk.v1017-read.txt` | `ios_xe_switchports/trunk.full.conf` | `719e6deee336f99b3800193f74f4593950172140683a8dbd46d1784e49ca0f40` |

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
