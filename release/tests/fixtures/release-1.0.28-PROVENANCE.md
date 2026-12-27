# NetOps 1.0.28 transfer source

The [release manifest](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.28/netops-1.0.28-manifest.json)
was downloaded unchanged on 2026-12-27. Its SHA-256
`ed535d972609c2d4ca093d75572d0e185fc9a20ec8b7482fc25965d93edfad02`
matches the [published checksum list](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.28/netops-1.0.28-SHA256SUMS)
and the entry in `transfer-order.json`.

The [annotated tag](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.28)
resolves to the manifest's source commit
`f3b07ddf11679ed436704befcf727c419102a0b5`.
The manifest identifies the OCI index of `ghcr.io/radek-cerny-soukr/netops`
by SHA-256 `467d4fa9c6798b82e89496e68076734bb4380f334f725303fe53315481303dea`
and its linux/amd64 image by SHA-256
`e7e288d8353101f49507c8c26eecbf2a926fd68a4add95851c8fc42f94504139`.

The transfer gates use the entry immediately preceding the candidate in
`transfer-order.json` so they can identify the source release offline.
