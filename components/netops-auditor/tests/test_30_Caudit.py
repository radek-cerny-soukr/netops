"""Load the Cisco audit layer and verify its native imports in fresh interpreters."""
import hashlib
from importlib import import_module
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest


NAMES = {
    "checks_cisco_ios": (
        "access_acl bpdu_guard default_vlan dhcp_snooping discovery external_login http idle_timeout "
        "local_password lockout no_ntp no_syslog ntp_auth snmp_community snmp_v3 source_route ssh_version "
        "storm_control syslog_level telnet trunk_native unused"
    ),
    "checks_cisco_nxos": (
        "access_acl bpdu_guard communities default_vlan dhcp_snooping edge_discovery external_login http "
        "idle_timeout lockout ntp_auth ntp_source snmp_users storm_control syslog_level syslog_target "
        "telnet trunk_native unused_up"
    ),
    "family_cisco": (
        "IOS_HEADER NXOS_END NXOS_FULL_ROLES NXOS_VERSION SSH_STEPS auxiliary frame ios_full_privilege "
        "known_end session_full verified visibility"
    ),
}


def layer(name):
    from netops_core import registry
    from netops_core.api import Family

    return registry.layer(Family.CISCO, "audit." + name)


def isolated():
    from netops_core import domain_schema, formats, plugins, rules
    from netops_core.config.policy import SYSLOG_LEVELS
    from netops_core.domain_schema import SSHStep, SectionVisibility, VISIBLE

    modules = {name: layer(name) for name in NAMES}
    for name, module in modules.items():
        assert module.__name__ == "netops_core.plugins.cs.audit." + name
        assert set(NAMES[name].split()) <= vars(module).keys()

    ios, nxos = modules["checks_cisco_ios"], modules["checks_cisco_nxos"]
    family = modules["family_cisco"]
    assert ios.SYSLOG_LEVELS is SYSLOG_LEVELS
    assert ios.SECTIONS is family.SECTIONS is formats.SECTIONS
    assert ios.VISIBLE is nxos.VISIBLE is VISIBLE
    assert nxos.section_missing is rules.section_missing
    for module in (ios, nxos):
        assert module.EVALUATED is rules.EVALUATED
        assert module.NOT_EVALUATED is rules.NOT_EVALUATED

    users = SSHStep("show snmp user", section="snmp users")
    steps = family.ssh_steps("show running-config", users)
    assert steps == family.SSH_STEPS
    assert steps["cisco-ios"][3] is steps["cisco-nxos"][1] is users
    assert [step.command for step in steps["cisco-ios"]] == [
        "show running-config", "show privilege", "show parser view", "show snmp user", "show ip ssh"]
    assert [step.command for step in steps["cisco-nxos"]] == [
        "show running-config", "show snmp user", "show nxapi", "show user-account"]

    checks = []

    def check(name, *, audit_context, status, partial, applies, offline_scope):
        assert audit_context is partial is True
        assert callable(status) and callable(offline_scope)
        assert applies is None or callable(applies)

        def record(function):
            checks.append(rules.Check(name, function, audit_context=audit_context, status=status,
                                      partial=partial, applies=applies, offline_scope=offline_scope))
            return function
        return record

    digests = {
        "cisco-ios": "66069bd40090042876f5c3c17498696130e25ab51fa420395413b290f9574b85",
        "cisco-nxos": "aa436bbaad90d1427a02bb385bb7e0a726ce4e2c73f0aef5122ecf44e0c51b75",
    }
    catalogs = {}
    for platform, module, count in (("cisco-ios", ios, 22), ("cisco-nxos", nxos, 19)):
        start = len(checks)
        module.register(check)
        assert len(checks) - start == count
        path = Path(module.__file__).with_name("catalog") / (platform + ".json")
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digests[platform]
        catalogs[platform] = rules.Catalog(path)

    engine = rules.RuleEngine(catalogs, checks, domain_schema)
    assert {rule.check for key in catalogs for rule in engine.load_catalog(key)} == set(engine.checks)
    tree = formats.parse("line vty 0 0\n transport input telnet\n")
    answers = {"privilege": "Current privilege level is 15", "cli view": "Current view is root"}
    sections = dict.fromkeys(answers, SectionVisibility(VISIBLE, "auxiliary-output"))
    snapshot = rules.SnapshotMetadata("cisco_ios", sections, answers, complete=True)
    context = rules.AuditContext(snapshot=snapshot, live=True)
    with patch.object(family, "ios_full_privilege", wraps=family.ios_full_privilege) as privilege:
        assert ios.IOS(tree, context).full("line vty")
        privilege.assert_called_once_with(answers["privilege"], answers["cli view"])
        privilege.reset_mock()
        family.visibility("cisco-ios", tree, answers, True, sections)
        privilege.assert_called_once_with(answers["privilege"], answers["cli view"])
    assert sections["line vty"] == SectionVisibility(VISIBLE, "verified-profile")
    telnet = engine.checks["ios_telnet_enabled"]
    assert telnet.offline_scope(tree)
    assert telnet.status(tree, context) == (rules.EVALUATED, "")
    assert telnet.function(tree, context)[0]["object_key"] == "vty:0"
    with patch.object(nxos, "section_missing", wraps=rules.section_missing) as missing:
        status = engine.checks["nxos_telnet"].status(tree, rules.AuditContext())
        missing.assert_called_once_with("feature")
        assert status == (rules.NOT_EVALUATED, rules.section_missing("feature"))

    assert "cs" in plugins.PACKAGE_NAMES
    assert not {"netops_auditor", "netops_helper", "netops_admin"}.intersection(sys.modules)
    assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {"cs"}


def check_layer(name, direct_first):
    path = "netops_core.plugins.cs.audit." + name
    assert path not in sys.modules
    if direct_first:
        direct = import_module(path)
        registered = layer(name)
    else:
        registered = layer(name)
        direct = import_module(path)
    assert direct is registered is sys.modules[path]
    target = NAMES[name].split()[0]
    with patch.object(direct, target, object()) as marker:
        assert getattr(registered, target) is marker
    with patch.object(registered, target, object()) as marker:
        assert getattr(direct, target) is marker
    assert "netops_auditor" not in sys.modules


def test_cisco_audit():
    subprocess.run([sys.executable, "-B", __file__], check=True, timeout=120)


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("order", ["direct-first", "registry-first"])
def test_native_layer_identity(name, order):
    subprocess.run([sys.executable, "-B", __file__, name, order], check=True, timeout=120)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        isolated()
    else:
        check_layer(sys.argv[1], sys.argv[2] == "direct-first")
