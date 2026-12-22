# NetOps 1.0.25 transfer source

The [release manifest](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.25/netops-1.0.25-manifest.json)
was downloaded unchanged on 2026-12-22. Its SHA-256
`8756d962381aa19c9141ccc975a8ed17e6ec305e649f54b2250ffba24bbbe163`
matches the [published checksum list](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.25/netops-1.0.25-SHA256SUMS)
and the entry in `transfer-order.json`.

The [annotated tag](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.25)
resolves to the manifest's source commit
`022b8e78c5e12df9fd93651ff5376a087b30817f`.
The manifest identifies the OCI index of `ghcr.io/radek-cerny-soukr/netops`
by SHA-256 `db108598834746f6542ecba754d4547b44f523ce0ea0c63bc0890d89af47b888`
and its linux/amd64 image by SHA-256
`15e83196b74cc96098c0284552a0b232a6ca1b7341c7ad6b3a74ebb182cf9986`.

The transfer gates use the entry immediately preceding the candidate in
`transfer-order.json` so they can identify the source release offline.
