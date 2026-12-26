# NetOps 1.0.27 transfer source

The [release manifest](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.27/netops-1.0.27-manifest.json)
was downloaded unchanged on 2026-12-25. Its SHA-256
`9802f43447a56434450e9252e7af8e34684b41b5add11d2fa8a5117f21040d28`
matches the [published checksum list](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.27/netops-1.0.27-SHA256SUMS)
and the entry in `transfer-order.json`.

The [annotated tag](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.27)
resolves to the manifest's source commit
`258bd8d200d13b0f935e5b23be345a06fe754dd0`.
The manifest identifies the OCI index of `ghcr.io/radek-cerny-soukr/netops`
by SHA-256 `7388c4fc11df6adecf018277a5400757f3fae4555273d08fad32c49aa1584084`
and its linux/amd64 image by SHA-256
`fa00090a455dc30a97d1f9deeaa045a813e722dcbb9489c6872544cb0d0303f9`.

The transfer gates use the entry immediately preceding the candidate in
`transfer-order.json` so they can identify the source release offline.
