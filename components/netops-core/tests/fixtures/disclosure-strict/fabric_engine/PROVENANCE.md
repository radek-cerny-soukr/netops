# Fabric Engine strict port-check fixtures

Golden projections of the Fabric Engine configuration snapshot (`ssh_read` `snapshot`, `snapshot_vlan`) over the
captures listed in `components/netops-core/tests/support/freeze_fabric_engine_port.py`:

- `*.v1.0.17.jsonl` and `*.v1.0.17.coverage.json`: the released 1.0.17 projection
  (`netops_helper.config_fabric_engine_adapter.project(output, query, transport_complete=True)`), run from a
  `git worktree` of tag `v1.0.17` (tag object `5791f7d11a9b3e00770ecf516f05bc4c1c4adbcf`, commit
  `54fb2d102bbb04590448bd44b2ae2deb5fd34648`, "Release netops 1.0.17") fetched from the release bundle.
- `*.standard-1.0.19.jsonl` and `*.standard-1.0.19.coverage.json`: the standard projection of the 1.0.19 tree
  (the same function in the 1.0.19 source, redaction version 2), the input of the strict layer.

Generated on 2026-12-10 UTC on the lab test host in the pinned `python:3.15.2-alpine3.24` image, without network:

```sh
python -B -I components/netops-core/tests/support/freeze_fabric_engine_port.py v1.0.17 <v1.0.17 worktree> <repository> <out>
python -B -I components/netops-core/tests/support/freeze_fabric_engine_port.py standard-1.0.19 <repository> <repository> <out>
```

The captures are the real Fabric Engine 9.3.1.0 running and startup configurations and excerpts of the Core
fixtures (`fabric-engine-9.3.1.0`), the Auditor 9.3.1.0 fabric excerpt and the 9.3.3.0 verbose reads of a physical
4220 and 5320 (`components/netops-auditor/tests/fixtures/fabric-engine`), the synthetic structure sample of the Core
fixtures and `secrets-derived.txt` here: a framed configuration derived from the 9.3.1.0 command forms with invented
secret values, names and documentation addresses, so that the secret-bearing commands and private context names of
the projection are exercised.

## SHA-256

```text
7c171f1acf7d8e7e88c7efc9af172c58feab69f76b447ff03758381b563a11a6  secrets-derived.txt
6f82385d79c58e3114edb95e168fb349147b602885807f73a2d97033a0a301d0  running-fabric-auto-sense.snapshot.standard-1.0.19.jsonl
7885dadcad5cc1bf23672873a990e275029589a56cedd7bf5939baee207bde18  running-fabric-auto-sense.snapshot.v1.0.17.jsonl
e43c46ce81395a435e8c7250634b773ac1a59915a478c8ddd420e064db444727  running-structure-derived.snapshot.standard-1.0.19.jsonl
6f87e830a5c634eccf82ee1a572aa79467c06116f5870eba2e320d6e95e47c39  running-structure-derived.snapshot.v1.0.17.jsonl
fd027fb0550829116c91c9200c031d5112c47613b71059aa552c88a28e665c39  running-verbose-4220-fe9330.snapshot.standard-1.0.19.jsonl
52a526b874ec7e2193f50226d6f96f9a94ab667b39674ba9e69f027617b10342  running-verbose-4220-fe9330.snapshot.v1.0.17.jsonl
6620d10dd7bf46c65eb1813299e8d35141547655a376c6668c97ab1fc943b59b  running-verbose-5320-fe9330.snapshot.standard-1.0.19.jsonl
6ba47aa922e6d581d1f43930f16c5a0a175bd89a20d983999e8c3a8ff9351258  running-verbose-5320-fe9330.snapshot.v1.0.17.jsonl
36ebfe7a40ff70f6f5f9cb2e04804df8dba84826ce0058f9911db574bb755458  running-vist-smlt-excerpt.snapshot.standard-1.0.19.jsonl
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  running-vist-smlt-excerpt.snapshot.v1.0.17.jsonl
35e6c5ef1676cc99cb3c8ab22aee95d43b3d07f3d605cc4c6cecbf8f99f2ff36  secrets-derived.snapshot.standard-1.0.19.jsonl
01d31e5b7c689ddd7795788bc4644ad4329c4a501d798fc45a298e14ea9d43f9  secrets-derived.snapshot.v1.0.17.jsonl
7d4e70783db1e5e1f6bafa62564ee98cf3b3175a9c6cdf682775e5926d75092f  snapshot-01-running.snapshot.standard-1.0.19.jsonl
17d0103f610d0454b378c60f304a2b1c1094478d8705f81ad5b18ae10299268e  snapshot-01-running.snapshot.v1.0.17.jsonl
7d4e70783db1e5e1f6bafa62564ee98cf3b3175a9c6cdf682775e5926d75092f  snapshot-01-running.snapshot_vlan.standard-1.0.19.jsonl
17d0103f610d0454b378c60f304a2b1c1094478d8705f81ad5b18ae10299268e  snapshot-01-running.snapshot_vlan.v1.0.17.jsonl
2d117c2182405acac7b601d068e39ec3e062f82cb7ee1ba710df99daf9c9ef10  snapshot-01-startup.snapshot.standard-1.0.19.jsonl
0dd1ff628be825d87283f7bfb3467c76b63437bd3ae0872fe0adf5560fdc32d8  snapshot-01-startup.snapshot.v1.0.17.jsonl
756df65351898e2a2f56a89ae693ac02b0685b063f25b9d1ac42df9d4b96f910  running-fabric-auto-sense.snapshot.standard-1.0.19.coverage.json
8d69863b319868341ed7b31a9de17dd5e70ce25a53245bfdb9ef4e3c77007fa6  running-fabric-auto-sense.snapshot.v1.0.17.coverage.json
962cec867bc10f1060093346022b8109f7d3f0a04f62cea7c21de7353f007b1e  running-structure-derived.snapshot.standard-1.0.19.coverage.json
e3dee29352d4c4c195b15f8addcfed64fd65bff4aeed443a439b894463d35bdb  running-structure-derived.snapshot.v1.0.17.coverage.json
a23b47db8a6a9e6889a286c4c3326983c53afff2e353436f0effa4696bd5398c  running-verbose-4220-fe9330.snapshot.standard-1.0.19.coverage.json
e539f85bffda3856e0bfdc41384f339f8317b84f31ba3ec2b85500b8bed472ac  running-verbose-4220-fe9330.snapshot.v1.0.17.coverage.json
6cfee8a9c2fe36bb11c2da755d5f832c4c3420ff0efc59235f10caeb0862db0b  running-verbose-5320-fe9330.snapshot.standard-1.0.19.coverage.json
d238f6daa8eb9e2571ee060d26ade840819f305e68c7f3da9e302253e4675227  running-verbose-5320-fe9330.snapshot.v1.0.17.coverage.json
a28bfb45161fd6073df8261855b6b04bc36a2d879b34fdf6a638f7a1e0d4f0ef  running-vist-smlt-excerpt.snapshot.standard-1.0.19.coverage.json
56cef1679686e4a9381cb17ecc54b8155ba9baf276d467eae3119f3f2339f720  running-vist-smlt-excerpt.snapshot.v1.0.17.coverage.json
d3c1406c0180a720c472e04688638f3a756d81e6476f6f095e27ebb3c42150a8  secrets-derived.snapshot.standard-1.0.19.coverage.json
70a6fe1df7d3e951cdcca33061d94e753f85d62cd8fe02ef8c054ca083c74b60  secrets-derived.snapshot.v1.0.17.coverage.json
4127c6fdd35c7487063c64a032103b64f59484f6fb4b71bb28cda7b26da6b1a9  snapshot-01-running.snapshot.standard-1.0.19.coverage.json
dbd59bddbb481f35dc10982b6f38974ecb0fd500b2357206fe8132e10635acd8  snapshot-01-running.snapshot.v1.0.17.coverage.json
bf39e785312b44566f2e982e77f87fbdc3a8813057ddc932e8d68e277048ec23  snapshot-01-running.snapshot_vlan.standard-1.0.19.coverage.json
ae5af71b0be9a4cc0343ba71531ebc7515f1f413b02514f69ea9f47200242601  snapshot-01-running.snapshot_vlan.v1.0.17.coverage.json
4127c6fdd35c7487063c64a032103b64f59484f6fb4b71bb28cda7b26da6b1a9  snapshot-01-startup.snapshot.standard-1.0.19.coverage.json
dbd59bddbb481f35dc10982b6f38974ecb0fd500b2357206fe8132e10635acd8  snapshot-01-startup.snapshot.v1.0.17.coverage.json
3c9dcd43bfadff2fd1782d7b1ae986839e77019324cfadbb2b476a2c79018a56  components/netops-core/tests/fixtures/fabric-engine-9.3.1.0/snapshot-01-running.txt
14ce4b772450a2d79638e983b2cb683b08d8045bb1256891002837aecbad6e7c  components/netops-core/tests/fixtures/fabric-engine-9.3.1.0/snapshot-01-startup.txt
ceb0d2f3e59f32e2aecc26af2f08c3ae7ed17b269c52ee6af5d827fa9d8eeec9  components/netops-core/tests/fixtures/fabric-engine-9.3.1.0/running-vist-smlt-excerpt.txt
b31e13b9bd207ccfa25c71be076acc0f1adb208ab2c07b6453df21c2febab610  components/netops-core/tests/fixtures/fabric-engine-9.3.1.0/running-structure-derived.txt
238ab15173ecffd4b31ef4094b813895dfef3029794d539d33f9b7e1137c3e2b  components/netops-auditor/tests/fixtures/fabric-engine/running-fabric-auto-sense.conf
efa07c583556333982a8fd538721dd1aa73f63808d75760940a551911fdd45b3  components/netops-auditor/tests/fixtures/fabric-engine/running-verbose-4220-fe9330.conf
5dc8bccab34fd6f7b89ed6fdba731e2b85ddcf2b98064667214ec83e3ad0adee  components/netops-auditor/tests/fixtures/fabric-engine/running-verbose-5320-fe9330.conf
```
