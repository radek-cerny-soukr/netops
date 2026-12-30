"""Cisco identity services in the fixed plugin list."""

import runpy
import subprocess
import sys
from unittest.mock import patch


def test_isolated_services_and_core_dispatch():
    subprocess.run([sys.executable, "-B", __file__], check=True, timeout=120)


def _isolated():
    from netops_core import failed_login, firmware_warnings as warnings, plugins, port_protection as ports, registry, tested
    from netops_core.api import Family
    from netops_core.config import audit_policy

    assert not any(name.startswith("netops_core.plugins.") for name in sys.modules)
    builds = registry.layer(Family.CISCO, "identity.tested_builds")
    assert "netops_core.plugins.cs.identity.ksys" not in sys.modules
    from netops_core.plugins import cs

    assert tuple((row.os, row.model, row.build) for row in cs.identities()) == tuple(
        (os, model, build) for os, entries in builds.CONNECTION.items() for model, build in entries)
    ksys = registry.layer(Family.CISCO, "identity.ksys")
    for name in ("CLI_PORT_NAMES", "FIRMWARE_RECORDS", "IOS_NAME_LENGTH", "IOS_PORT_NAMES", "LOGIN_PATTERNS",
                 "NXOS_PORT", "NXOS_PORT_NAMES", "PORT_PROTECTION_PLATFORMS", "_CISCO_IOS", "_CISCO_XE",
                 "_MODEL_RECORDS", "_NXOS", "_cisco", "port_pattern", "port_rules", "read_version_model"):
        assert name in vars(ksys), name
    assert ports.IOS_PORT_NAMES is ksys.IOS_PORT_NAMES
    assert cs.login_patterns() is ksys.LOGIN_PATTERNS
    assert cs.firmware_records() is ksys.FIRMWARE_RECORDS
    assert tuple(ksys.FIRMWARE_RECORDS) == tuple(builds.CONNECTION) == ("cisco_ios", "cisco_xe", "cisco_nxos")
    assert tuple(failed_login._ACCOUNTS) == tuple(builds.CONNECTION)
    assert ksys._NXOS == (failed_login._PAM_ILLEGAL_USER, failed_login._PAM_AUTHENTICATION_FAILURE)
    assert ksys._cisco(ksys.IOS_NAME_LENGTH)[0].truncated == ksys._CISCO_IOS[0].truncated == 15
    assert ksys._CISCO_XE[0].truncated is None

    tested.VERIFIED_FIRMWARE = tested._release_order(tested._connection_firmware(cs.identities()))
    assert tuple(tested.VERIFIED_FIRMWARE) == tuple(builds.CONNECTION)

    events = []
    original = registry.layer

    def layer(family, name):
        assert family is Family.CISCO
        events.append(name)
        return original(family, name)

    registry.layer = layer
    lookup = registry._family_rows

    def registered(os, hook):
        events.append((os, hook))
        return lookup(os, hook)

    registry._family_rows = registered
    assert audit_policy.PORT_PROTECTION_PLATFORMS == {"eos", "junos", "ios", "iosxe", "nxos"}
    assert events == ["identity.ksys"]
    assert audit_policy.POLICY_FIELDS["ios"] == audit_policy.PORT_PROTECTION_FIELDS
    assert ksys.PORT_PROTECTION_PLATFORMS == ksys.CLI_PORT_NAMES.keys() == {"ios", "iosxe", "nxos"}
    for profile, os, short, long in (
        ("ios", "cisco_ios", "Gi1/2", "GigabitEthernet1/2"),
        ("iosxe", "cisco_xe", "Tw1/2", "TwoGigabitEthernet1/2"),
        ("nxos", "cisco_nxos", "Eth1/2", "Ethernet1/2"),
    ):
        events.clear()
        assert failed_login.patterns(os) is ksys.LOGIN_PATTERNS[os][0]
        assert failed_login.account_names(os, 'username "Example" role user') == {"example"}
        assert events == [(os, "login_patterns")] * 2
        assert ports.port_protected(profile, long + ".3", [short])
        assert ksys.port_rules(profile).aliases is ksys.CLI_PORT_NAMES[profile]
        assert ksys.port_pattern(profile) is (ksys.NXOS_PORT if profile == "nxos" else ports.CLI_PORT)
        original_pattern = ksys.port_pattern

        def pattern(p):
            events.append(("pattern", p))
            return original_pattern(p)

        with patch.object(ksys, "port_pattern", pattern), patch.object(ksys, "port_rules", wraps=ksys.port_rules) as rules:
            events.clear()
            assert ports.valid_protected_port(profile, short)
            assert events == ["identity.ksys", ("pattern", profile), "identity.ksys"]
            rules.assert_called_once_with(profile)
        assert ports.valid_protected_port(profile, short)
        assert not ports.valid_protected_port(profile, short + "-1")
        version = builds.CONNECTION[os][0][1]
        if profile == "nxos":
            model = "Nexus9000"
            output = f"Cisco Nexus Operating System (NX-OS) Software\nNXOS: version {version}\ncisco {model} Chassis"
        else:
            model = "Sample"
            banner = "Cisco IOS XE Software" if profile == "iosxe" else "Cisco IOS Software"
            output = f"{banner}, Version {version}\ncisco {model} (processor)"
        record = ksys.FIRMWARE_RECORDS[os]
        assert record.commands == {"show version"}
        assert record.read("") == (None, None)
        assert record.read(output) == ksys.read_version_model(os, output) == (version, model)
        events.clear()

        def read(text):
            events.append(("read", text))
            return record.read(text)

        with patch.dict(ksys.FIRMWARE_RECORDS, {os: record._replace(read=read)}), warnings.firmware_result() as finish:
            data = output.replace("\n", "\r\n").encode()
            warnings.observe_cli("device", profile, "show version", 255, data)
            assert not events
            warnings.observe_cli("device", profile, "show interfaces", 0, data)
            assert events == [(os, "firmware_records")] and finish({}) == {}
            warnings.observe_cli("device", profile, "show version", None, data)
            assert events == [(os, "firmware_records")] * 2 + [("read", output)]
            assert warnings.observed_version("device") == version
            assert warnings.observed_model("device") == model
        with warnings.firmware_result() as finish:
            warnings.observe_cli("device", profile, "show version", 1, data)
            assert finish({})["warnings"][0]["code"] == "firmware_version_unknown"

    assert "cs" in plugins.PACKAGE_NAMES and not plugins._ROLES
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
    assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
    assert all(m.split(".")[2] == "cs" for m in sys.modules if m.startswith("netops_core.plugins."))

    # Only the historical cross-family catalog needs the Linux identity layer.
    registry.layer = original
    before = set(sys.modules)
    assert list(failed_login.CATALOG) == ["linux", "cisco_nxos", "cisco_ios", "cisco_xe"]
    assert {m for m in sys.modules.keys() - before if m.startswith("netops_core.plugins.")} == {
        "netops_core.plugins.lx", "netops_core.plugins.lx.identity", "netops_core.plugins.lx.identity.login_patterns"}


def test_release_and_package_read_the_same_ordered_evidence():
    from netops_core import registry, tested
    from netops_core.api import Family
    from netops_core.plugins import cs

    outside = runpy.run_path(tested.__file__)["VERIFIED_FIRMWARE"]
    assert list(outside.items()) == list(tested.VERIFIED_FIRMWARE.items())
    connection = registry.layer(Family.CISCO, "identity.tested_builds").CONNECTION
    assert all(model is None for entries in connection.values() for model, _ in entries)
    assert tuple(row for os in connection for row in tested.identities(os)) == cs.identities()
    assert list(tested._connection_firmware(cs.identities()).items()) == [
        (os, tested.VERIFIED_FIRMWARE[os]) for os in connection]


if __name__ == "__main__":
    _isolated()
