# APKINDEX fixtures for release/tests/test_apk_pins.py

Derived (reduced) fixtures. `APKINDEX-x86_64` and `APKINDEX-aarch64` keep the field layout of the Alpine v3.24 main
index for each architecture (location: the constant `URL` in `release/apk_pins.py`): paragraphs of `C:`, `P:`, `V:`,
`A:` lines. The versions are those of the index on 2026-12-18 (BusyBox 1.37.0-r35 on x86_64 and 1.37.0-r32 on
aarch64, SQLite 3.54.1-r1 / 3.54.1-r0); the checksums are placeholders. The test packs each text into an
APKINDEX.tar.gz with a separate signature member, as Alpine publishes it. `Dockerfile` is a reduced product Dockerfile
with the same base image line and `apk add` forms (upstream pin `~`, exact pin `=`).
