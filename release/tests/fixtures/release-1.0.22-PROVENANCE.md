# Acceptance assets of NetOps 1.0.22

[Public release](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.22),
downloaded 2026-12-14. The 25 public, already anonymized acceptance reports
and both manifests are byte-for-byte copies. Client details refer to private
evidence by digest only. No private transcripts or machine identities are included.
The checksum list contains only the 27 corresponding lines from
[SHA256SUMS](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.22/netops-1.0.22-SHA256SUMS)
(original SHA-256 `c7d6ade752b0424707c3a344ba77e015fa7601fa9807f7f1917605377e54d0f7`).
The filtered list has SHA-256
`e3d1876af3ad1d6e35e4206b4f6586562583406661ae8b19376ee4433b098866`.
Run `sha256sum -c netops-1.0.22-SHA256SUMS` inside the fixture to verify all 27 files.
The fixture tests acceptance, without verifying a release signature.

Only the public summaries and manifests were selected. The release reports
use check IDs, outcomes and hashes in place of private session logs.
Running `components/netops-helper/tests/support/anonymize_fixture.py --check`
on the 28 files with a separate output directory produced identical bytes.
The privacy, lab identifier and task marker checks in `release/check_source.py`
also found no private data. No mapping file was used.

The [release manifest](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.22/netops-1.0.22-manifest.json)
provides the commit and OCI index digest, independently checked against
[the tag](https://api.github.com/repos/radek-cerny-soukr/netops/commits/v1.0.22)
and [the image index](https://ghcr.io/v2/radek-cerny-soukr/netops/manifests/1.0.22).
The commit is `2256bfc364efd32a8e99df1ed6422cb18dcf36a0` and the index digest is
`sha256:9f683c23ca110a2d6627c8682498d8e1920ac9ce21e5b59ce56bf53cb91188c9`.
The three installations record the optional self-test as NOT RUN.
