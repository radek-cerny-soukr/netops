# Installed-image assessment evidence for 7814c63020591981d3033e31518f82b1ae620356

The 2026-11-27 checks covered these platform manifests.

| Platform | Manifest digest | ELF and configuration probe | Python bindings probe | NUL guard tests |
| --- | --- | --- | --- | --- |
| linux/amd64 | `sha256:3852f335414b0188e666a32ec34822d979e05b9403e6461b2b2b9cad2699fe60` | rc 0 | rc 0 | 8 passed, rc 0 |
| linux/arm64 | `sha256:1c9dbdc25d25379921704242ff96da077903899434a625056d8cae2b0241c0c2` | rc 0 | rc 0 | 8 passed, rc 0 |

For each digest, the filesystem was obtained with `docker create` and `docker export`. The probe inventoried 140 ELF files with `readelf -dW --dyn-syms` and checked the package versions and OpenSSL configuration. Both images contained `libssl3` and `libcrypto3` at `3.5.9-r1`. Outside the libraries themselves, only `c_rehash` imported a `PEM_X509_INFO_read` function. The Python `_ssl` extension imported `SSL_CTX_load_verify_locations` and `PEM_read_bio_X509`. No external binary imported the checked CMS or PKCS#7 verification, QUIC, DANE or DTLS functions. The cryptography extension had no dependency on Alpine OpenSSL. The PadLock engine was present on amd64. The OpenSSL configuration contained no active `ssl_conf`, Suite B, include or FIPS directive.

The bindings check ran Python without network access, as UID and GID 51000, in a read-only container. On both platforms it reported Python 3.15.2, OpenSSL 3.5.9 for `ssl` and OpenSSL 4.0.3 for cryptography. `OPENSSL_CONF` was unset, `aioquic` and `qh3` were absent, and Python `ssl` exposed no QUIC, DANE or DTLS API. The arm64 run used the emulator from the pinned BuildKit image.

The same installed Python ran `-B -m unittest -v test_required_nul_rejection test_nul_rejection_syslog` from `/opt/netops/tests` on each platform. The tests cover the Admin device, check and notification addresses, the Auditor REST destination and the stored syslog host. The resolution and connection guards and the TLS setup reviewed for the preceding images are unchanged. The runtime source changes since that review are in Admin snapshot redaction and schema planning. See the preceding [OpenSSL runtime probe](../openssl-runtime-7bd90fb/README.md).
