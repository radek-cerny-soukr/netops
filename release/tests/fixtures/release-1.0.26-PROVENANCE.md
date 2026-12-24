# NetOps 1.0.26 transfer source

The [release manifest](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.26/netops-1.0.26-manifest.json)
was downloaded unchanged on 2026-12-23. Its SHA-256
`c06ba903b69144872b3d7a3060a2db04182bf9a5e4278b4fb78c2ef1a5110280`
matches the [published checksum list](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.26/netops-1.0.26-SHA256SUMS)
and the entry in `transfer-order.json`.

The [annotated tag](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.26)
resolves to the manifest's source commit
`bb840fac87a83dfe086cf02d529fe5a881c1cc25`.
The manifest identifies the OCI index of `ghcr.io/radek-cerny-soukr/netops`
by SHA-256 `c1351e5add590915ccbe487a9bc25902a7526c8f989273030d3e43d746ebcab0`
and its linux/amd64 image by SHA-256
`8fc76f1e0ae67ca1c5450211652fb6fcbed8f961eecb343cd6aa1dffdf8505a5`.

The transfer gates use the entry immediately preceding the candidate in
`transfer-order.json` so they can identify the source release offline.
