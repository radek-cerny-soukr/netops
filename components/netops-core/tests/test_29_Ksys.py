"""EOS and Junos identity rules and registry lookups."""

import re
import runpy
import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_core import failed_login, firmware_warnings, port_protection, registry, tested
from netops_core.api import Family
from netops_core.config import audit_policy
from netops_core.config.policy import PolicyError
from netops_core.disclosure import failed_logins
from netops_core.plugins.ar.identity import ksys as eos
from netops_core.plugins.ju.identity import ksys as junos


@pytest.mark.parametrize("family", ["ar", "ju"])
def test_direct_import_needs_no_registry_or_other_family(family):
    script = f"""
import sys
from netops_core.plugins.{family}.identity import ksys
from netops_core import plugins

assert ksys.CONNECTION.keys() == ksys.FIRMWARE_RECORDS.keys() == ksys.LOGIN_PATTERNS.keys()
for os in ksys.CONNECTION:
    assert ksys.FIRMWARE_RECORDS[os].read("") == (None, None)
    assert list(ksys.LOGIN_PATTERNS[os][1]([])) == []
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
assert not {{"netops_helper", "netops_auditor", "netops_admin"}}.intersection(sys.modules)
assert all(m.split(".")[2] == "{family}" for m in sys.modules if m.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_connection_scope_and_release_order():
    assert eos.CONNECTION == {"arista_eos": (("cEOSLab", "4.36.1F"), ("cEOSLab", "4.36.1F-48405728.4361F"))}
    assert junos.CONNECTION == {"juniper_junos": ("26.2R1.7",), "juniper_junos_els": ("26.2R1.7",)}
    connections = {**eos.CONNECTION, **junos.CONNECTION}
    rows = [row for os, entries in connections.items() for row in tested._identities(os, entries, None)]
    rows.extend(tested._identities("arista_eos", ("other",), "read"))
    assert tested._connection_firmware(rows) == connections
    outside = runpy.run_path(tested.__file__)["VERIFIED_FIRMWARE"]
    ordered = tested._release_order({**outside, **connections})
    assert list(outside.items()) == list(ordered.items())
    start = list(outside).index("cisco_nxos") + 1
    assert list(outside)[start:start + 4] == [*connections, "ruckus_unleashed"]


def test_eos_reuses_openssh_and_the_username_reader():
    patterns, reader = eos.LOGIN_PATTERNS["arista_eos"]
    assert patterns is failed_login.CATALOG["linux"]
    assert failed_logins.account_names(reader, 'username "Example" role user\nuser other') == {"example"}
    assert failed_logins.successful_logins(patterns, "sshd[2]: Accepted password for Example from host") == {"example"}


@pytest.mark.parametrize("os", ["juniper_junos", "juniper_junos_els"])
def test_junos_log_and_account_forms(os):
    patterns, reader = junos.LOGIN_PATTERNS[os]
    assert (patterns, reader) == junos.LOGIN_PATTERNS["juniper_junos"]
    lines = [r'set system login user "Case\"One" class operator', "user ignored {", "}",
             "system {", "login {", 'user "Two Words" { ## comment', "}", "}", "}"]
    assert list(reader(lines)) == ['Case"One', "Two Words"]
    text = "sshd[4]: Failed password for Example from host"
    [(_, _, pattern, found)] = failed_logins.matches(patterns, text, "failed")
    assert found["name"] == "Example" and pattern.account_exists is None
    assert patterns[-1] is failed_login._SSHD_ACCEPTED


def test_eos_version_and_model_have_independent_uniqueness():
    record = eos.FIRMWARE_RECORDS["arista_eos"]
    assert isinstance(record, firmware_warnings.FirmwareRecords)
    assert record.commands == {"show version"}
    text = "Arista cEOSLab\nSoftware image version: 4.36.1F (engineering build)\n"
    assert record.read(text + text) == ("4.36.1F", "cEOSLab")
    assert record.read(text + "Software image version: 5") == (None, "cEOSLab")
    assert record.read(text + "Arista other") == ("4.36.1F", None)


@pytest.mark.parametrize("os", ["juniper_junos", "juniper_junos_els"])
@pytest.mark.parametrize("label", ["Software Release", "Base OS boot"])
def test_junos_alternative_version_only_without_a_unique_primary(os, label):
    record = junos.FIRMWARE_RECORDS[os]
    assert record.commands == {"show version", "show version | no-more"}
    text = f"Model: sample\nJUNOS {label} [26.2R1.7]\n"
    assert record.read(text) == ("26.2R1.7", "sample")
    assert record.read(text + "Junos: 25") == ("25", "sample")
    assert record.read(text + "Junos: 25\nJunos: 27") == ("26.2R1.7", "sample")
    assert record.read("Model: sample") == (None, "sample")


def test_port_selection_and_vlan_validation():
    for short, long in [("E", "Ethernet"), ("Et", "Ethernet"), ("Ma", "Management"), ("Po", "Port-Channel")]:
        assert port_protection.valid_protected_port("eos", short + "2")
        assert port_protection.port_protected("eos", long + "2.3", [short + "2"])
    assert port_protection.port_protected("eos", "Et2", ["E1-3"])
    assert not port_protection.valid_protected_port("eos", "E3-1")
    assert isinstance(junos.port_pattern(), re.Pattern)
    assert port_protection.valid_protected_port("junos", "xe-0/0/1.12345")
    assert not port_protection.valid_protected_port("junos", "xe-0/0/1.123456")
    assert port_protection.port_protected("junos", "xe-0/0/1", ["xe-0/0/1.2"])
    assert port_protection.port_name("ios", "E2") == "e2"
    facts = audit_policy.PolicyFacts(frozenset(), {}, "certificate", 1, None)
    adapter = audit_policy.PolicyAdapter("junos", facts)
    assert adapter.management_vlan("0042") == "42"
    assert adapter.management_vlan("Data_1.2") == "data_1.2"
    assert adapter.management_vlan("A" * 63) == "a" * 63
    for value in ("ALL", "None", True, "A" * 64, "x y", "1a"):
        with pytest.raises(PolicyError, match="invalid management VLAN name"):
            adapter.management_vlan(value)
    with pytest.raises(PolicyError, match="invalid management VLAN ID"):
        adapter.management_vlan(4095)
    with pytest.raises(PolicyError, match="invalid management VLAN name"):
        audit_policy.PolicyAdapter("ios", facts).management_vlan("Data")


def test_read_exec_checks_transport_before_stripping_and_keeps_raw_bytes(monkeypatch):
    from netops_core import ssh_collection

    calls = []
    original = registry.layer

    def layer(family, name):
        calls.append((family, name))
        return original(family, name)

    monkeypatch.setattr(registry, "layer", layer)
    command = "show configuration | display set"
    data = b"set example\r\nreader@switch> \r\n\r\n"
    result = SimpleNamespace(stdout=data, stderr=b"", rc=0)

    def read(cmd):
        return ssh_collection.read_exec(lambda _: result, cmd, configuration=True)

    for prefix, reason in [(b"--More--\n", "pager"), (b"\x00", "truncated"), (b"\xff", "invalid-utf8"),
                           (b"permission denied\n", "permission-denied"), (b"unknown command\n", "command-unavailable")]:
        result.stdout = prefix + data
        assert read(command) == (result.stdout, "", reason)
    result.stdout, result.rc = data, 1
    assert read(command) == (data, "", "transport-error")
    assert not calls
    result.rc = 0
    assert read(command) == (data, "set example\n", "")
    assert calls == [(Family.JUNIPER, "identity.ksys")]
    assert read("show version") == (data, "set example\nreader@switch> \n\n", "")
    result.stdout = b"set example\nreader@switch> more\n"
    assert read(command) == (result.stdout, result.stdout.decode(), "")


def test_core_observes_only_identity_commands_and_preserves_failure_status():
    output = b"Model: sample\r\nJunos: 26.2R1.7\r\n"

    def observe(command, status):
        firmware_warnings.observe_cli("device", "juniper_junos_els", command, status, output)

    with firmware_warnings.firmware_result() as finish:
        observe("show version", 255)
        observe("show interfaces", 0)
        assert finish({}) == {}
        observe("show version | no-more", None)
        assert firmware_warnings.observed_version("device") == "26.2R1.7"
        assert firmware_warnings.observed_model("device") == "sample"
    with firmware_warnings.firmware_result() as finish:
        observe("show version", 1)
        [warning] = finish({})["warnings"]
        assert warning["code"] == "firmware_version_unknown"
