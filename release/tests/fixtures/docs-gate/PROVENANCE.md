# Provenance of the docs_gate and enrollment_diff fixtures

Byte-exact excerpts of the public repository; nothing is edited. README excerpts are the `## What's new in ...` and `## Releases and upgrades` sections, quickstart excerpts the section `## Upgrade from the previous release` up to `### Before the upgrade`, notes are whole files. `pr17` is the documentation pull request after 1.0.13 (branch `hermes/docs-po-1013`). On main 208c8b13 (after 1.0.13) the excerpted README lines (same line numbers), docs/quickstart-1.0.md and release/notes-1.0.13.md are byte-identical with tag v1.0.13 (README.md changed only in the support matrix), so the `1.0.13-*` files also stand for 208c8b13. The 1.0.12 notes are taken from main 208c8b13, where the lab identifiers of the tagged text are removed (no other change; see the CHANGELOG of 1.0.13). The enrollment snapshots were written by `release/enrollment_diff.py --write-snapshot` from the release tags.

| File | Revision | Source | Lines (1-based, inclusive) |
|---|---|---|---|
| `1.0.11-README.md` | `v1.0.11` | `README.md` | 19-29, 30-43, 531-537 |
| `1.0.11-quickstart.md` | `v1.0.11` | `docs/quickstart-1.0.md` | 815-861 |
| `1.0.11-notes-1.0.11.md` | `v1.0.11` | `release/notes-1.0.11.md` | whole file |
| `1.0.12-README.md` | `v1.0.12` | `README.md` | 19-34, 35-45, 46-59, 562-568 |
| `1.0.12-quickstart.md` | `v1.0.12` | `docs/quickstart-1.0.md` | 817-863 |
| `1.0.12-notes-1.0.12.md` | `208c8b132b8ee7b1bf2d24ba2a67734a4633cfb3` | `release/notes-1.0.12.md` | whole file |
| `1.0.13-README.md` | `v1.0.13` | `README.md` | 7-10, 48-51 |
| `1.0.13-quickstart.md` | `v1.0.13` | `docs/quickstart-1.0.md` | 831-872 |
| `1.0.13-notes-1.0.13.md` | `v1.0.13` | `release/notes-1.0.13.md` | whole file |
| `pr17-README.md` | `30d65bfd749c3eda976faae12e57372f2f92a4c3` | `README.md` | 7-10, 54-57 |
| `pr17-quickstart.md` | `30d65bfd749c3eda976faae12e57372f2f92a4c3` | `docs/quickstart-1.0.md` | 844-885 |
| `pr17-notes-1.0.13.md` | `30d65bfd749c3eda976faae12e57372f2f92a4c3` | `release/notes-1.0.13.md` | whole file |
| `pr17-CHANGELOG-1.0.13.md` | `30d65bfd749c3eda976faae12e57372f2f92a4c3` | `CHANGELOG.md` | 3–7 |
| `208c8b13-CHANGELOG.md` | `208c8b132b8ee7b1bf2d24ba2a67734a4633cfb3` | `CHANGELOG.md` | whole file |
| `enrollment-1.0.10.json` | `v1.0.10` | `enrollment_diff.py --write-snapshot` | computed |
| `enrollment-1.0.11.json` | `v1.0.11` | `enrollment_diff.py --write-snapshot` | computed |
| `enrollment-1.0.12.json` | `v1.0.12` | `enrollment_diff.py --write-snapshot` | computed |
| `enrollment-1.0.13.json` | `v1.0.13` | `enrollment_diff.py --write-snapshot` | computed |
| `api-1.0.11.json` | `v1.0.11` | `api_compare.py --write-snapshot` | computed |
| `api-1.0.12.json` | `v1.0.12` | `api_compare.py --write-snapshot` | computed |
| `api-1.0.13.json` | `v1.0.13` | `api_compare.py --write-snapshot` | computed |

The fixture commit does not record the Python version used to generate the
enrollment snapshots. All eight stored `binding()` and `require()` code hashes
match the original `ast.dump` serialization on both Python 3.11.18 and 3.12.16.
These bodies produce no `type_params=[]` fields under 3.12, so the hashes cannot
distinguish the two generators. The native dumps on Python 3.13.18 and 3.14.10
produce different hashes. The canonical serializer reproduces all eight
fixture hashes on Python 3.11 through 3.14.
