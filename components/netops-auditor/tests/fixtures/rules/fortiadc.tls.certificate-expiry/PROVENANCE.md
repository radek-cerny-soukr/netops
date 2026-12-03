# FortiADC certificate validity and bindings

`rest-projection.json` is an allow-listed projection of successful management HTTPS GET
responses from FortiADC-KVM 7.6.7 build 0676 on 2026-12-01, read with a dedicated read-only
account. Requests used `vdom=global`; group-member requests also supplied `pkey`.
The capture keeps certificate validity timestamps, object relationships, group-member counts
and HTTP payload structure. It omits TLS identity data, credentials, certificate material
and unrelated fields. Object names are replaced consistently before serialization.
The projected file was checked with the Helper fixture anonymizer
(`components/netops-helper/tests/support/anonymize_fixture.py --check`).
Tests identify any derived cases separately.
