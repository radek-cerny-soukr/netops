# NetOps 1.0.24 transfer source

The [release manifest](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.24/netops-1.0.24-manifest.json)
was downloaded unchanged on 2026-12-21. Its SHA-256
`9c138a518b682d3bbed06c6f28b4d7c8618250f82ff1a3d2038ddfd4ae0ab4e0`
matches the [published checksum list](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.24/netops-1.0.24-SHA256SUMS)
and the entry in `transfer-order.json`.

The [annotated tag](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.24)
resolves to the manifest's source commit
`2da7c92fb0a65174096f8196f31fa82d5f8fa374`.
The manifest identifies the OCI index of `ghcr.io/radek-cerny-soukr/netops`
by SHA-256 `81241481527cfca6febbe8fe74445d20795e6d085ae5914f7547900a85bf462f`
and its linux/amd64 image by SHA-256
`555c2fac5950c8563162d77709cd759ffd49227a20c74d0010e4f0857f06b561`.

The transfer gates use the entry immediately preceding the candidate in
`transfer-order.json` so they can identify the source release offline.
