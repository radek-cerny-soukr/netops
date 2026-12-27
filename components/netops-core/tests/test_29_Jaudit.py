"""Junos audit contracts exercised directly, without role bindings."""

from importlib.resources import files
import re
import subprocess
import sys

import pytest

from netops_core import domain_schema, formats, rules
from netops_core.domain_schema import HIDDEN, UNPROVEN, VISIBLE, SSHStep, SectionVisibility
from netops_core.platforms import AUDITOR_CATALOGS
from netops_core.plugins.ju.audit import checks_juniper_junos as probes, family_junos as family, l1_junos

PLATFORM = "juniper-junos"


def test_direct_import_and_check_stay_in_the_juniper_plugin():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ju.audit import checks_juniper_junos, family_junos, l1_junos
from netops_core.rules import AuditContext

tree = l1_junos.parse("set system services telnet")
assert family_junos.frame("juniper-junos", "", tree) is True
assert checks_juniper_junos.checks()[0].function(tree, AuditContext())[0]["object_key"] == "telnet"
assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins))
assert not plugins._ROLES
assert not {"netops_auditor", "netops_admin", "netops_helper"}.intersection(sys.modules)
assert all(name.split(".")[2] == "ju" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_catalog_and_local_declarations():
    path = files("netops_core.plugins.ju.audit") / "catalog" / "juniper-junos.json"
    declarations = probes.checks()
    engine = rules.RuleEngine({PLATFORM: rules.Catalog(path)}, declarations, domain_schema)
    catalog, digest = engine.load_catalog_digest(PLATFORM)
    assert digest == "845b4874d456ba5ab1acee4c83275426a67478505f6763906a5d17c22e3bb2b5"
    assert len(catalog) == len(declarations) == 19
    assert {rule.check for rule in catalog} == set(engine.checks)
    for check in declarations:
        assert check.audit_context and check.partial and not check.contextual
        assert callable(check.status) and callable(check.offline_scope)
    tree = l1_junos.parse("set system services telnet")
    hits, states = engine.evaluate(tree, "example", "switch", catalog, context=rules.AuditContext())
    assert states["juniper-junos.mgmt.telnet-enabled"] == ("evaluated", "")
    assert [(hit.object_key, hit.line, hit.evidence) for hit in hits] == [("telnet", 1, (("state", "enabled"),))]
    assert states["juniper-junos.time.ntp-auth"] == ("not-evaluated", "policy-not-configured")
    assert states["juniper-junos.time.no-ntp-source"] == ("not-evaluated", "visibility-unproven")
    empty = l1_junos.parse("")
    assert engine.checks["junos_no_ntp_source"].offline_scope(empty)
    assert not engine.checks["junos_telnet_enabled"].offline_scope(empty)


def test_shared_catalog_keeps_the_inventory_os_for_switching_defaults():
    assert AUDITOR_CATALOGS[PLATFORM] == ("juniper_junos", "juniper_junos_els")
    tree = l1_junos.parse("set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members Blue")
    sections = {"interfaces": SectionVisibility(VISIBLE, "verified-profile")}
    for os, expected in (("juniper_junos", (None, "els-port-unproven")), ("juniper_junos_els", ("access", ""))):
        snapshot = rules.SnapshotMetadata(os, sections, complete=True, tree=tree)
        context = rules.AuditContext(snapshot=snapshot, live=True)
        assert probes._l2_port(tree, context, "ge-0/0/1")[1:] == expected


def test_steps_parser_and_session_proof():
    assert family.l1_junos is l1_junos
    assert l1_junos.TOKEN is formats.TOKEN and l1_junos.ParseError is formats.ParseError
    assert family.SSH_STEPS[PLATFORM] == (
        SSHStep("show configuration | display set | no-more", snapshot=True),
        SSHStep("show configuration | display inheritance | display set | no-more", section="inheritance"),
        SSHStep("show cli authorization", section="session role"),
    )
    empty = l1_junos.parse("")
    assert family.frame(PLATFORM, "", empty) is False
    assert family.auxiliary(family.SSH_STEPS[PLATFORM][1], empty, {}) is False
    assert family.unterminated(l1_junos.parse("set system services ssh\nbroken\n")) == 2
    answer = "Current user: 'operator' class 'super-user'"
    assert family.session_full(answer, "operator") is True
    assert family.session_full(answer, "other") is False
    assert family.session_full(answer.replace("super-user", "read-only"), "operator") is False


@pytest.mark.parametrize("line", ["set vlans Blue vlan-id 20", "deactivate vlans Blue"])
def test_version_and_last_section_are_independent(line):
    text = "set version 26.2R1.7\n" + line + "\n## end\n{master:0}\n"
    match = family.verified(PLATFORM, l1_junos.parse(text), text)
    assert isinstance(match, re.Match) and match.group() == "26.2R1.7"
    assert family.documented_end(text) is True
    assert family.documented_end(text + "set system services ssh\n") is False
    invalid = "set version unknown\n"
    assert family.verified(PLATFORM, l1_junos.parse(invalid), invalid) is None
    assert family.verified(PLATFORM, l1_junos.parse(line), line) is False
    denied = text + "set system ACCESS-DENIED\n"
    assert family.verified(PLATFORM, l1_junos.parse(denied), denied) is False


def test_inheritance_requires_complete_output_and_respects_deactivation_and_hidden_sections():
    text = ("set system apply-groups Base\nset interfaces apply-groups Base\n"
            "deactivate system services telnet\nset snmp ACCESS-DENIED\n")
    tree = l1_junos.parse(text)
    assert family.auxiliary(family.SSH_STEPS[PLATFORM][1], tree, {}) is True
    answer = "set system services telnet\nset system services ssh\n"
    assert family.joined(tree, answer, lambda data, parsed: False) is None
    joined = family.joined(tree, answer, lambda data, parsed: data == answer and parsed.malformed is None)
    assert joined.statements == tree.statements + (l1_junos.Statement(2, ("system", "services", "ssh"), True),)
    sections = {}
    assert family.visibility(PLATFORM, joined, {}, True, sections) is None
    assert sections == {
        "vlans": SectionVisibility(VISIBLE, "content"),
        "interfaces": SectionVisibility(UNPROVEN, "inheritance-unresolved"),
        "snmp": SectionVisibility(HIDDEN, "access-denied"),
    }
