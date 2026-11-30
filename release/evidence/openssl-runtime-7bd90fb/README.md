# OpenSSL runtime probe for 7bd90fb0e93ff807e84a596b5139e66e56d93035

The installed-image probes ran on 2026-11-27. This record transcribes observations from the ELF and Python bindings probe logs for these platform manifests.

| Platform | Image manifest digest | ELF and configuration probe rc | Python bindings probe rc |
| --- | --- | ---: | ---: |
| linux/amd64 | `sha256:746cdb56bbeb60161ff43c939c488ea9a47886a1a80c02c057dc71ac46029dd7` | 0 | 0 |
| linux/arm64 | `sha256:3bc8dd0eff9562885922f01cb290f0d46b7158e823b2ef32841250f3aa90d896` | 0 | 0 |

## Installed image observations

- The ELF inventory used `readelf -dW` and `readelf --dyn-syms --wide` on each exported filesystem. Both images report Alpine `libcrypto3` and `libssl3` at `3.5.9-r1`. The only external ELF importer of the `PEM_X509_INFO_read` family was `usr/bin/c_rehash` (`PEM_X509_INFO_read_bio`). Python's `_ssl` imported `SSL_CTX_load_verify_locations` and `PEM_read_bio_X509`. The inventory found no relevant OpenSSL CMS or PKCS#7 verification, QUIC, DANE or DTLS imports.
- Both configuration checks reported `openssl-config etc/ssl/openssl.cnf no active ssl_conf, Suite B or include`. Both Python probes asserted that `OPENSSL_CONF` was unset in the tested container.
- The bindings probe ran as uid/gid 51000 in a read-only container without a network. It reported Python 3.15.2, OpenSSL 3.5.9 for `ssl` and OpenSSL 4.0.3 for the `cryptography` wheel. It checked that `aioquic` and `qh3` were absent and that Python's `ssl` namespace exposed no QUIC, DANE or DTLS API.

## Suite B source review

OpenSSL documents `SUITEB128`, `SUITEB128ONLY` and `SUITEB192` as cipher strings that enable Suite B. The review checked the configured server and cipher selection as well as the image configuration. [OpenSSL 3.5.9 cipher documentation](https://github.com/openssl/openssl/blob/openssl-3.5.9/doc/man1/openssl-ciphers.pod.in)

The gateway constructs Uvicorn's configuration with its certificate and key at `src/netops/gateway.py:815`. The pinned Uvicorn version is 0.54.0 (`requirements.lock:662`). Its `Config` defaults both `ssl_ciphers` and `ssl_context_factory` to `None`. Its context constructor calls `set_ciphers` only for a non-empty cipher string. [Uvicorn 0.54.0 configuration](https://github.com/Kludex/uvicorn/blob/0.54.0/uvicorn/config.py#L110-L130), [Uvicorn 0.54.0 TLS defaults](https://github.com/Kludex/uvicorn/blob/0.54.0/uvicorn/config.py#L224-L231)

```bash
git grep -niE 'set_ciphers|SSLContext|create_default_context|SUITEB|ssl_ciphers|ssl_context_factory|OPENSSL_CONF|set_cert_flags' \
  -- Dockerfile compose.yaml src ':(glob)components/*/src/**'
```

The search returned rc 0 with 20 lines, all imports, type annotations or client TLS contexts. There were no matches for cipher overrides, Suite B, `OPENSSL_CONF` or certificate flag setters. Context construction is in these files.

| Source | Lines |
| --- | --- |
| `src/netops/audit.py` | 363 |
| `src/netops/capture.py` | 286 |
| `src/netops/health.py` | 34 |
| `src/netops/intent.py` | 92 |
| `components/netops-admin/src/netops_admin/backup.py` | 83 |
| `components/netops-admin/src/netops_admin/notify.py` | 75, 145 |
| `components/netops-auditor/src/netops_auditor/collect.py` | 373 |
| `components/netops-core/src/netops_core/fortiadc_https.py` | 27 |
| `components/netops-helper/src/netops_helper/engine.py` | 5899, 5905, 5924, 6101, 6110, 6127 |
| `components/netops-helper/src/netops_helper/inventory.py` | 713 |
| `components/netops-helper/src/netops_helper/wifi_rest.py` | 231, 235 |

## Runtime startup review

`Dockerfile:63` starts `netops-start` with `serve` (`Dockerfile:64`). The launcher directly executes Python with the `netops` CLI (`release/start.c:22` and `:29`). The CLI dispatches `serve` to bootstrap (`src/netops/cli.py:154`). Bootstrap spawns Python role workers and hands off to the gateway (`src/netops/bootstrap.py:143` and `:149`). The healthcheck invokes `netops health` (`Dockerfile:65`).

```bash
git grep -niE 'c_rehash|(^|[^A-Za-z])rehash([^A-Za-z]|$)|update-ca-certificates' \
  -- Dockerfile release/start.c compose.yaml src ':(glob)components/*/src/**'
```

The search returned rc 1 with zero matches. `c_rehash` is installed in the probed images. The startup, healthcheck and first-party runtime code have no invocation of it.
