# Provenance of the 1.0.13 acceptance fixtures

`release-1.0.13/` holds public assets of the GitHub release v1.0.13, downloaded unchanged from
https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.13 (published 2026-11-24):
the 26 acceptance reports (`acceptance-*.json`), `netops-1.0.13-acceptance-manifest.json`,
`netops-1.0.13-manifest.json`, `netops-1.0.13-SHA256SUMS` and `netops-1.0.13-SHA256SUMS.sigstore.json`.
`sha256sum -c --ignore-missing netops-1.0.13-SHA256SUMS` in that directory prints `OK` for all 28 listed
files that are present. The SBOMs, scans, gate results, vulnerability assessments, `compose.yaml` and
`env.example` of the release are omitted; the tests add small stand-ins for them.

`addendum-1.0.13.md` is derived: the output of `release/release_addendum.py --historical` for `release-1.0.13/`
with the stand-ins of the omitted files (`acceptance_fixture.AcceptanceDir`), after cosign verified the Sigstore
bundle with the maintainer's identity of quickstart step 5.
