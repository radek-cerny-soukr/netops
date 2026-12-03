"""FortiADC configuration exports for the Admin audit before and after changes.

The base is the real `show full-configuration` of FortiADC-KVM 7.6.7 build0676 the Auditor tests use
(`tests/v1/fixtures/fortiadc_7_6_7_full_export.conf`, provenance in
`components/netops-auditor/tests/fixtures/fortiadc-collect/PROVENANCE.md`). Derived variants (marked here, built in
code): the write account of the test inserted as a system administrator, and the changes a test needs after a write
(a new administrator open to every address, plaintext access on an interface, a second VDOM, a cut-off body).
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

EXPORT = Path(__file__).resolve().parents[3] / "tests" / "v1" / "fixtures" / "fortiadc_7_6_7_full_export.conf"
IDENTITY = ("FortiADC-KVM", "7.6.7", "0676")
# the identity answer of the live session: Version in column 0, as the Core session delivers it (PROVENANCE.md)
STATUS = ("Version: FortiADC-KVM v7.6.7,build0676,260101 (GA)\nHostname: adc-lab\n"
          "Serial-Number: FADCVM0000000000\n")


@lru_cache(maxsize=1)
def _real():
    text = EXPORT.read_text(encoding="utf-8")
    # Redaction gave distinct script keys a common placeholder in the measured export.
    # Restore their distinctness using fixture-only labels.
    start = text.index("config system health-check-script\n")
    end = text.index("\nend\n", start)
    lines = text[start:end].splitlines(keepends=True)
    for index, line in enumerate(lines):
        if line.strip() == "edit <UNVERIFIED:unclassified-field>":
            lines[index] = line.replace("<UNVERIFIED:unclassified-field>", f"script-{index}")
    return text[:start] + "".join(lines) + text[end:]


def _insert(text, block, entry):
    marker = "config %s\n" % block
    head, found, tail = text.partition(marker)
    assert found, block
    return head + marker + entry + tail


def export(login="netops-rw", *, system_admin=True, profile=None):
    """The real export with the write account of a test: a system administrator by default (derived).

    The real export already holds the system administrator `admin`, the write account of the measured lab."""
    if login == "admin" and system_admin:
        return _real()
    if system_admin:
        entry = "edit %s\n    set is-system-admin yes\n    set trusted-hosts 192.0.2.10/32 ::1/128\nnext\n" % login
        return _insert(_real(), "system admin", entry)
    entry = ("edit %s\n    set is-system-admin no\n    set vdom root\n    set trusted-hosts 192.0.2.10/32 ::1/128\n"
             "    set access-profile %s\nnext\n" % (login, profile or login))
    return _insert(_real(), "system admin", entry)


def with_open_admin(text, name="rogue"):
    """A new administrator whose trusted hosts are every address: a new medium finding (derived)."""
    entry = ("edit %s\n    set is-system-admin no\n    set vdom root\n    set trusted-hosts 0.0.0.0/0 ::/0\n"
             "    set access-profile user01\nnext\n" % name)
    return _insert(text, "system admin", entry)


def with_plaintext_access(text):
    """port1 additionally allows http: a new medium finding (derived from the real allowaccess line)."""
    old = "    set allowaccess https ping ssh snmp\n"
    assert old in text
    return text.replace(old, "    set allowaccess https ping ssh snmp http\n", 1)


def with_second_vdom(text):
    """A second VDOM in `system vdom`: the visibility of the export is unverified (derived)."""
    return _insert(text, "system vdom", "edit vd2\n    set status disable\nnext\n")


def truncated(text):
    """The export cut in the middle of a block (derived)."""
    return text[: len(text) // 2]


def with_secret_names(text, canary):
    """An administrator name and a trusted-hosts value that carry a canary (derived, redaction)."""
    entry = ("edit %s\n    set is-system-admin no\n    set vdom root\n    set trusted-hosts %s\n"
             "    set access-profile user01\nnext\n" % (canary, canary))
    return _insert(text, "system admin", entry)


def read(login, text=None):
    """The validated read as DeviceAccess.fortiadc_audit_read returns it (the same Auditor validation)."""
    from netops_admin.access import fortiadc_audit_rejected
    from netops_auditor import fortiadc_audit

    audited = fortiadc_audit.audited(IDENTITY, (export(login) if text is None else text).encode("utf-8"), login)
    if audited.integrity_reason or audited.context is None:
        raise fortiadc_audit_rejected(audited.integrity_reason or "context-missing")
    return audited
