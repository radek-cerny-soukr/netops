# NetOps 1.0.15 runtime vulnerability checks

The checks ran on 2026-12-01 against images built from product tree `61e579fe3ceb8482662db8a5eff8418a5ccbe6c9` at revision `337a82230072da6932aa73b0140c37d9c979b71a`. The downloaded manifest bytes and the configuration bytes from `docker save` matched their SHA-256 digests.

| Platform | Image manifest digest | Configuration digest |
| --- | --- | --- |
| linux/amd64 | `sha256:fad12885530ef75e65e804c39809bbf570ca3952b7479f604c80699253129cd6` | `sha256:e39624929a87e09ff5604736cd28861d5a1b59f7dcc01c5e79c24b51fd6d1e07` |
| linux/arm64 | `sha256:ee5e82c6f4ba8a61ca9cfbe6bccc884b5c597722887f9f84d737e5aee477ac8b` | `sha256:3185a0357cf02d07d8775af0dacec1eadd0adb284cfb9dfd41387ce34357825d` |

These probe results describe the two manifests above. The assessments use Alpine package provenance and the source paths described below. Recheck on 2026-12-04 or before assessing another build, whichever comes first.

## Alpine packages

The Alpine 3.24 main indexes on x86_64 and aarch64 and both installed APK databases returned the following versions and origins.

| Packages | Version | Origin |
| --- | --- | --- |
| `libcrypto3`, `libssl3` | `3.5.9-r2` | `openssl` |
| `busybox`, `busybox-binsh`, `ssl_client` | `1.37.0-r32` | `busybox` |

The OpenSSL package recipe applies the patches for CVE-2026-107493 and CVE-2026-124709 and lists `3.5.9-r2` as fixed for both. The Alpine 3.24 security database reports the same fixed revision. It lists no fixed revision for CVE-2026-107494, CVE-2026-121482, CVE-2026-35190, CVE-2026-84786, CVE-2026-95690 or CVE-2025-60876. [OpenSSL backports](https://github.com/alpinelinux/aports/commit/451182c954b0df3bb2cfa3072612dddd3563dbe1), [BusyBox package recipe](https://github.com/alpinelinux/aports/blob/3.24-stable/main/busybox/APKBUILD).

## OpenSSL runtime

- Both filesystem exports were checked with `readelf -dW` for dependencies on `libcrypto.so.3` and `libssl.so.3` and with `readelf --dyn-syms --wide` for undefined API symbols. The only external importer of a `PEM_X509_INFO_read` function was `c_rehash`, which imports `PEM_X509_INFO_read_bio`. Python's `_ssl` imported `SSL_CTX_load_verify_locations` and `PEM_read_bio_X509`. The inventory found no CMS or PKCS#7 verification, QUIC, DANE or DTLS imports among consumers of the Alpine libraries. The `cryptography` extension had no dependency on either Alpine library.
- Both runtime probes ran with uid/gid 51000 on a read-only filesystem without a network. They reported OpenSSL 3.5.9 for Python `ssl` and OpenSSL 4.0.3 for `cryptography`. Python `ssl` exposed no QUIC, DANE or DTLS API, and `aioquic` and `qh3` were absent.
- The gateway gives Uvicorn the certificate and key for TLS over TCP in `src/netops/gateway.py`. The installed Uvicorn 0.54.0 configuration left `ssl_ciphers` and `ssl_context_factory` unset. All first-party TLS context construction used ordinary certificate or fingerprint paths, with no cipher override or Suite B flag. Neither image has active `ssl_conf`, an include or a Suite B setting in `/etc/ssl/openssl.cnf`. Both runtime probes confirmed that `OPENSSL_CONF` was unset. [OpenSSL cipher documentation](https://github.com/openssl/openssl/blob/openssl-3.5.9/doc/man1/openssl-ciphers.pod.in).
- The Helper uses the `pysnmp` UDP transport for SNMP. Runtime startup executes `netops-start`, which directly launches the Python CLI. Bootstrap starts the Python workers and gateway. The startup, healthcheck and first-party sources contain no invocation of `c_rehash`.

## BusyBox runtime

Both images resolve `/usr/bin/wget` and `/bin/sh` to `/bin/busybox` and ship the `ssl_client` executable. The affected HTTP request construction belongs to the wget applet. The shell link and TLS helper share the BusyBox source package. The startup, healthcheck and first-party runtime use no wget or `ssl_client` invocation.

## Python runtime

The probes reported CPython 3.15.2 on Linux with POSIX path handling on x86_64 and aarch64. The first-party runtime has no `tarfile` import or extraction filter call. CVE-2026-107784 concerns Windows drive-relative path handling. The fix is merged in the CPython 3.15 branch. On 2026-12-01, the latest 3.15 maintenance release and the latest Docker Official Image for the Python 3.15 / Alpine 3.24 combination still used 3.15.2. The published tag `python:3.15.2-alpine3.24` matched the Dockerfile pin `sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd`. [CPython 3.15 backport](https://github.com/python/cpython/pull/161355), [Python releases](https://www.python.org/ftp/python/), [Docker Official Image tags](https://hub.docker.com/_/python/tags?name=alpine3.24).

## Source checks

Run these searches from the product checkout. The first search returned no matches. The second returned 21 lines covering first-party TLS client context imports, construction, typing and CA loading. It returned no cipher override, custom context factory, Suite B flag or `OPENSSL_CONF` setting.

```bash
git grep -niE 'wget|ssl_client|busybox|c_rehash|(^|[^A-Za-z])rehash([^A-Za-z]|$)|update-ca-certificates|tarfile|extractall' \
  -- Dockerfile release/start.c compose.yaml src ':(glob)components/*/src/**'
git grep -niE 'ssl_ciphers|ssl_context_factory|load_verify_locations|SSLContext|create_default_context|SUITEB|OPENSSL_CONF|set_ciphers|set_cert_flags' \
  -- Dockerfile compose.yaml src ':(glob)components/*/src/**'
```
