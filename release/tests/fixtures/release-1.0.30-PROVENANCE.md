# NetOps 1.0.30 transfer source

On 2026-12-29 we compared the archived
[release manifest](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.30/netops-1.0.30-manifest.json)
with line 27 of the release asset inventory (`publish/assets.sha256`).
The fixture preserves the original bytes. Its SHA-256
`cd90abeb315dadf5d562fc62551d9dd696114935260f9b2051317307473c469d`
matches the inventory entry and the pin in `transfer-order.json`.

The manifest names `radek-cerny-soukr/netops` and source commit
`f706ebf5320507d049baf05e5d529f11205e4038`, the release baseline used for
the comparison. It records attempt 1 of the
[release workflow](https://github.com/radek-cerny-soukr/netops/actions/runs/52462484103)
and the following digests for `ghcr.io/radek-cerny-soukr/netops`.

| Object | SHA-256 in the manifest |
|---|---|
| OCI index | `d07ff781cbae15aa533988e88f6e9a5fa2a60c98f843c68cf3964321236ed69b` |
| linux/amd64 | `e73b326494db93edc37829f716b3de7812458d5b7346c4b1dc3b59cdb5318365` |
| linux/arm64 | `218b7a4b20cbb32d1e047927acf31f5fec6f849921a75874504037bae3edf934` |
