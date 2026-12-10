# Cisco NX-OS strict grammar: port-check fixtures

The port check compares the strict projection of the standard text with the released 1.0.17 allowlist over
the same capture (`test_disclosure_strict_cisco_nxos.py`).

## Captures (`captures/`)

| File | Source | Kind |
|---|---|---|
| `admin-nexus9300v-baseline.txt` | `components/netops-admin/tests/fixtures/nxos_9_3_12/show-running-config__baseline.txt` | live Nexus 9300v, NX-OS 9.3(12), anonymised (see that directory's README) |
| `auditor-nexus9000v.txt` | `components/netops-auditor/tests/fixtures/cisco-nxos-taxonomy/nexus9000v-9.3.12/show-running-config.txt` | live Nexus 9000v, NX-OS 9.3(12), anonymised (see that PROVENANCE) |
| `helper-nexus9300v.txt`, `helper-nexus-peer-a.txt`, `helper-nexus-peer-b.txt` | `components/netops-helper/tests/fixtures/real/cisco_nxos/nxos_config_9.3.12/*-running.out` | live captures stored after the 1.0.17 allowlist (marker lines, restored frame) |
| `synthetic-edges.txt` | written for this test | banner, PEM certificate, quoted and backslash continuations, secret keywords and hashes in descriptions, routing blocks, invalid values |
| `synthetic-crlf.txt` | written for this test | CRLF line endings |
| `synthetic-tab.txt` | written for this test | a tab in the indentation, refused by the 1.0.17 allowlist |

## Frozen outputs

`freeze.py` runs the NX-OS stream redactor of one release over every capture with no known target secret
(`forbidden` empty) and writes its output; `manifest.json` holds the sha256 of each capture and output, or the
refusal reason.

- `v1.0.17/`: the released 1.0.17 allowlist, `NxosStreamRedactor(..., projection=True)` (an indented hidden
  line is one space and the marker); `v1.0.17-record/`: the same with `projection=False`, the form of a stored
  version 1 record.  Tree: tag `v1.0.17` (commit `5791f7d11a9b3e00770ecf516f05bc4c1c4adbcf`) from
  `ref/v1.0.17.bundle`, checked out with `git worktree add`.
- `standard/`: the standard redaction of the 1.0.19 tree (`NxosStreamRedactor`, secret classes masked).

Commands (PC-Radek, 2026-12-10, `python:3.15.2-alpine3.24@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd`,
`--network none --read-only`):

    python -B freeze.py --tree <v1.0.17 worktree> --release 1.0.17 --out <dir>
    python -B freeze.py --tree <1.0.19 tree> --release 1.0.19 --out <dir>

sha256 of the inputs:

    0de9db1df266ee4a9f5590b36655af44ff74123110811efd3c97330b11df999b  freeze.py
    4e1d47ae55b771df12a9c94b4d7f4bd3a7147569bb62f3090c14f3239d0bbe5a  captures/admin-nexus9300v-baseline.txt
    83ccbd89234486a76f86b1050a4adb2a1d91431fcc6f446cbc00c076a3ab7ac5  captures/auditor-nexus9000v.txt
    7250ce8582c13f6b393b2f70ea7f57fffb4c8db60f21655f00c1a509aa529531  captures/helper-nexus-peer-a.txt
    6f6018e7b33df6e11f52bfcf71343f1aa224c34012616d105529cd72b47820f4  captures/helper-nexus-peer-b.txt
    5e67a5f0b5aae93a3841d67fa3b09e1ba02411eecb2d10398422fd5ebedbf28a  captures/helper-nexus9300v.txt
    a0a3d009b37d61492fede07a6600dbb022e5dff18e831d2d6c97ba937f227d6c  captures/synthetic-crlf.txt
    93ed59927eb9a89786417d10025d8105a438f9999e51b06847fe128ceeb3ec13  captures/synthetic-edges.txt
    bef3dda6b872e350c89ac7cdad2a53dc87b14008fadb03af4d6d8eebb4f48c64  captures/synthetic-tab.txt

The outputs' sha256 are in `manifest.json`; the test checks every file against it.
