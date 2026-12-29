# NetOps 1.0.29 transfer source

On 2026-12-28 we verified the archived copy of the
[release manifest](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.29/netops-1.0.29-manifest.json)
against the release asset inventory and the post-release verification report.
The fixture preserves the original bytes. Its SHA-256
`1e541cd53008fc1b9fc651fdad1f55c8aa17b4da2e85466639cb9b0f50279b7b`
matches the inventory entry and the pin in `transfer-order.json`.

The report records verification of the signed
[checksum list](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.29/netops-1.0.29-SHA256SUMS)
and the [release tag](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.29).
The tag resolves to the manifest's source commit
`77838534ab4345984e79abab8bb3ab8815ba4294`.
The [release workflow](https://github.com/radek-cerny-soukr/netops/actions/runs/52168599177)
published the images under `ghcr.io/radek-cerny-soukr/netops`.

| Object | SHA-256 in the manifest |
|---|---|
| OCI index | `b3d266ffcea35635ad8795d64ffee934d3205059aef07e2a9651e834ea09c6f9` |
| linux/amd64 | `241ee5af41db1cf51cad3f9efe4ca39a3283647be517dadcfead71e8e2ef1cbb` |
| linux/arm64 | `92babac714478e0a183f32b4f25dbd092d78c8d21210a64d32a4c64aa8a6f507` |
