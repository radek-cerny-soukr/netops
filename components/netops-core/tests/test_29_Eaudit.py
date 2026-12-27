"""Exercise the native EOS audit layer in isolation."""

import json
import subprocess
import sys
from importlib.resources import files

import pytest

from netops_core import domain_schema, formats, rules
from netops_core.domain_schema import SSHStep
from netops_core.platforms import MANIFEST, DeviceIdentity, device_identity
from netops_core.plugins.ar import audit
from netops_core.plugins.ar.audit import checks_arista_eos, family_eos

PLATFORM = "arista-eos"
HEADER = "! Command: show running-config"
DEVICE = "! device: example (cEOSLab, EOS-4.36.1F)"
SESSION = {"username": "reader", "service": "sshd", "state": "established", "role": "network-admin"}


def test_layer_loads_without_roles_or_other_plugins():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ar.audit import checks_arista_eos, family_eos

assert checks_arista_eos.checks() and family_eos.SSH_STEPS
assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins))
assert not plugins._ROLES
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
assert all(name.split(".")[2] == "ar" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_catalog_and_local_declarations():
    path = files(audit) / "catalog" / "arista-eos.json"
    checks = checks_arista_eos.checks()
    engine = rules.RuleEngine({PLATFORM: rules.Catalog(path)}, checks, domain_schema)
    catalog, digest = engine.load_catalog_digest(PLATFORM)
    assert digest == "433f0618b4dc7b168617128071a7b4df9b5d1d5cbbf0720ab38b9e2d79f10182"
    assert len(catalog) == len(checks) == 20
    assert [rule.check for rule in catalog] == [item.name for item in checks]
    assert all(item.audit_context and item.partial and callable(item.status)
               and callable(item.offline_scope) for item in checks)
    acl = engine.checks["arista-eos.mgmt.access-acl"]
    assert not acl.applies({})
    assert acl.applies({"management_prefixes": ["192.0.2.0/24"]})


def test_live_partial_finding_keeps_the_unproven_default():
    tree = formats.parse("management telnet\n   vrf example\n      no shutdown\n")
    check = next(item for item in checks_arista_eos.checks() if item.name == "arista-eos.mgmt.telnet-enabled")
    assert check.offline_scope(tree) and not check.offline_scope(formats.parse(""))
    sections = {"management telnet": domain_schema.SectionVisibility(domain_schema.VISIBLE, "verified-profile")}
    for complete in (False, True):
        metadata = rules.SnapshotMetadata("arista_eos", sections, complete=complete)
        context = rules.AuditContext(snapshot=metadata, live=True)
        expected = (rules.EVALUATED, "") if complete else (rules.NOT_EVALUATED, "telnet-scope-unproven")
        assert check.status(tree, context) == expected
        assert list(check.function(tree, context)) == [
            {"section": "management telnet", "object_key": "example", "line": 3,
             "evidence": {"reason": "telnet-listener-enabled"}}
        ]


def test_collection_step_order():
    assert family_eos.SSH_STEPS[PLATFORM] == (
        SSHStep("show running-config", snapshot=True),
        SSHStep("show snmp user", section="snmp users"),
        SSHStep("show users detail | json", section="session role"),
    )


@pytest.mark.parametrize(("line", "needed"), [
    ("", False), ("snmp-server user reader", True), ("snmp-server group readers", True),
    ("no snmp-server user reader", False), ("snmp-server location example", False),
])
def test_snmp_request_depends_on_snapshot(line, needed):
    step = family_eos.SSH_STEPS[PLATFORM][1]
    assert family_eos.auxiliary(step, formats.parse(line), {}) is needed


@pytest.mark.parametrize("prefix", ["", "> show running-config\n"])
def test_frame_and_identity_require_separate_evidence(prefix):
    text = f"{prefix}{HEADER} at line 1\n{DEVICE}\nend\n"
    tree = formats.parse(text)
    spec = MANIFEST["arista_eos"]
    assert family_eos.frame(PLATFORM, text, tree) is True
    assert family_eos.verified(PLATFORM, tree, text) is True
    identity = family_eos.identity(spec, text)
    assert isinstance(identity, DeviceIdentity)
    assert identity == device_identity(spec.os, "4.36.1F", "cEOSLab")
    unknown = f"{prefix}{HEADER}\nend\n"
    assert family_eos.frame(PLATFORM, unknown, formats.parse(unknown)) is True
    assert family_eos.verified(PLATFORM, formats.parse(unknown), unknown) is False
    assert family_eos.identity(spec, unknown) == device_identity(spec.os)


@pytest.mark.parametrize("text", ["", "end\n", f"{HEADER}\n{DEVICE}\n", f"{HEADER}\nend\nextra\n"])
def test_incomplete_or_unrecognized_frame(text):
    assert family_eos.frame(PLATFORM, text, formats.parse(text)) is False


@pytest.mark.parametrize(("rows", "full"), [
    ([SESSION, dict(SESSION, username="other")], True), ([SESSION, SESSION], False),
    ([dict(SESSION, role="network-operator")], False), ([dict(SESSION, state="closed")], False),
    ([dict(SESSION, service="console")], False), ([SESSION, None], False), ([], False),
])
def test_exactly_one_matching_administrative_ssh_session(rows, full):
    answer = json.dumps({"vtys": dict(enumerate(rows))})
    assert family_eos.session_full(answer, "reader") is full


def test_malformed_session_is_unproven():
    assert family_eos.session_full("{", "reader") is False
