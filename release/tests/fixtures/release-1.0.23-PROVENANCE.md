# NetOps 1.0.23 transfer source

On 2026-12-15 the [release manifest](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.23/netops-1.0.23-manifest.json)
was downloaded unchanged. Its SHA-256 matches GitHub release asset 884611443
and the entry in `transfer-order.json`.

The [annotated tag](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.23)
resolved through GitHub's Git refs and tags APIs to commit
`486e505bd2154ee15f73da0628362705b5ebad63`.
An anonymous GET of the OCI index for `ghcr.io/radek-cerny-soukr/netops:1.0.23`
gave SHA-256 `b280759d579232ccdc2f3c2b112b284e0ed303e0b32a41f80b2e54f96b8c79d9`
over the response bytes and a linux/amd64 descriptor with SHA-256
`bf88c54eb18af96ed58d1e71232486854b1452c730ff191a819ed6fab91a49cf`.

The reviewed order lists releases followed by the candidate. When preparing
the next release, add the published manifest and its hash to the previous
entry and append the new version. Both gates use the entry immediately
before the version in the source tree, including in an offline checkout.
