"""Synthetic variants of Auditor test_collect and test_schema_checks FortiOS inputs."""

import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from netops_core import api, domain_schema, rules
from netops_core.plugins.ft.audit import fortios_audit as audit, schema_checks, schema_reports, scoped_fortios
from netops_core.plugins.ft.identity.fortios import parse
from netops_core.schema import Library

from ft_parity import digest
from ft_parity_expected import FORTIOS_SNAPSHOTS


def metadata(text, answers=None, visibility=None):
    host = SimpleNamespace(
        collect=SimpleNamespace(ANSI=re.compile(r"\x1b\[[0-9;]*m"), PAGER=re.compile("--More--")),
        platforms=SimpleNamespace(SnapshotMetadata=rules.SnapshotMetadata),
    )
    return audit.snapshot_metadata(SimpleNamespace(text=text), answers or {}, visibility or {}, host=host)


@pytest.mark.parametrize("tail,reason", [
    ("", "truncated"), ("end\n--\x1b[0mMore--", "pager"), ("end\n\b", "pager"),
])
def test_incomplete_snapshot(tail, reason):
    result = metadata("config system global\n" + tail)
    assert not result.complete and result.tree is None
    assert result.integrity_reason == reason


def test_readback_and_probe_gaps():
    text = "config system admin\n edit example\n set accprofile super_admin\n next\nend\n"
    probe = "firewall policy"
    result = metadata(text, {audit.ADMIN: text.replace("super_admin", "limited"), probe: "0"},
                      {probe: audit.VERIFIED})
    assert result.complete
    context = rules.AuditContext(snapshot=result, live=True)
    assert audit.live_admin_gap(result.tree, context) == "admin-profile-mismatch"
    assert result.auxiliary["evidence-gaps"]["dangling_reference"] == audit.TRUNCATED


def test_effective_defaults_leave_original_intact():
    text = "config system global\nend\n"
    result = metadata(text, {audit.GLOBAL: "config system global\n set admintimeout 5\nend\n"})
    effective = audit.effective_tree(result.tree, rules.AuditContext(snapshot=result))
    assert effective.section(audit.GLOBAL).value("admintimeout") == "5"
    assert result.tree.section(audit.GLOBAL).value("admintimeout") is None


def library():
    return Library(dict(format=1, platform="fortios", hardware="FortiGate-VM64-KVM",
                        os_version="7.6.7", build="3704", config={
        "firewall address": dict(kind="table", scope="vdom", available=True, attrs={}),
        "firewall addrgrp": dict(kind="table", scope="vdom", available=True, attrs={
            "member": dict(type="string", multi=True, ref={"tables": ["firewall address"]}),
        }),
    }))


def test_unmeasured_reference_on_incomplete_snapshot():
    tree = parse("config firewall addrgrp\n edit group\n set member missing\n next\nend\n")
    hits, coverage = schema_checks.references(library(), tree, complete=False)
    assert not hits and not coverage["snapshot_complete"]
    assert coverage["fields"]["firewall addrgrp::member"]["status"] == rules.NOT_EVALUATED
    assert schema_checks.references(library(), tree)[0][0]["evidence"]["value"] == "missing"


def test_invalid_scope_uses_plugin_error():
    with pytest.raises(api.CheckError, match="explicit global"):
        scoped_fortios.views(library(), parse("config system global\nend\n"))


def test_scoped_engine(tmp_path):
    path = tmp_path / "catalog.json"
    rows = [{"id": "fortios.mgmt." + name.replace("_", "-"), "version": 1, "check": name,
             "class": "fakt", "severity": "low", "evidence_fields": ["value"], "sections": [],
             "title": name, "remediation": "Review"} for name in scoped_fortios.PRIMARY_PATHS]
    path.write_text(json.dumps({"rules": rows}))
    checks = [rules.Check(row["check"], lambda tree: ()) for row in rows]
    engine = rules.RuleEngine({"fortios": rules.Catalog(path)}, checks, domain_schema)
    tree = parse("config global\nend\nconfig vdom\n edit root\n next\nend\n")
    findings, states = scoped_fortios.run(library(), tree, "tenant", "device", engine=engine)
    assert not findings
    assert states['["root","fortios.mgmt.management-fortios-address-unused"]'] == (rules.EVALUATED, "")
    assert states['[null,"fortios.mgmt.password-policy"]'][0] == rules.NOT_EVALUATED


def test_reject_duplicate_manifest_fields(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text('{"tenant":"first","tenant":"second"}')
    with pytest.raises(ValueError, match="duplicate report field"):
        schema_reports.document(path, 1024)


AUDITOR_FIXTURES = Path(__file__).resolve().parents[2] / "netops-auditor/tests/fixtures"
# The host's snapshot patterns as Auditor collect.ANSI and collect.PAGER define them.
PARITY_HOST = SimpleNamespace(
    collect=SimpleNamespace(
        ANSI=re.compile("\x1b\\[[0-9;]*[A-Za-z]"),
        PAGER=re.compile(r"(?:^|[\r\n]) *--[ \t]*More[ \t]*--(?=[ \t]*(?:[\r\n\x08]|$))", re.I | re.M)),
    platforms=SimpleNamespace(SnapshotMetadata=rules.SnapshotMetadata),
)


def snapshot_cases():
    clean = (AUDITOR_FIXTURES / "fortios_clean.conf").read_text(encoding="utf-8")
    admin = 'config system admin\n    edit "netadmin"\n        set accprofile "prof_admin"\n    next\nend\n'
    return {
        "clean": (clean, {}, ()),
        "global-readback": (clean, {"system global": "config system global\n    set admintimeout 5\nend\n"}, ()),
        "admin-readback-mismatch": (clean, {"system admin": admin, "@admin-readback": admin}, ()),
        "probe-verified": (clean, {"firewall policy": "3"}, ("firewall policy",)),
        "truncated": (clean.rsplit("end\n", 1)[0], {}, ()),
        "pager": (clean + "--More--", {}, ()),
    }


def test_every_snapshot_case_is_pinned():
    assert sorted(snapshot_cases()) == sorted(FORTIOS_SNAPSHOTS)


@pytest.mark.parametrize("name", sorted(FORTIOS_SNAPSHOTS))
def test_snapshot_metadata_and_effective_tree_match_auditor(name):
    # fortios_clean.conf with derived readbacks, probe and interruptions, against the pinned results of the
    # Auditor's fortios_audit.snapshot_metadata and effective_tree of release 1.0.23.
    text, answers, verified = snapshot_cases()[name]
    expected = FORTIOS_SNAPSHOTS[name]
    result = audit.snapshot_metadata(SimpleNamespace(text=text), answers,
                                     {section: audit.VERIFIED for section in verified}, host=PARITY_HOST)
    assert (result.complete, result.integrity_reason) == (expected["complete"], expected["integrity_reason"])
    assert digest(result) == expected["metadata"]
    effective = audit.effective_tree(result.tree, rules.AuditContext(snapshot=result))
    assert digest(effective) == expected["effective_tree"]
