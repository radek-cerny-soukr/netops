"""Cisco read layers through the registry and direct imports."""

from datetime import datetime
from importlib import import_module
from importlib.util import find_spec
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch

import pytest


NAMES = {
    "config_cisco_projection": """
        PLATFORMS nxos_defaults_command read_command select
    """.split(),
    "config_cisco_ios": """
        MARKER REDACTION_VERSION StreamRedactor
    """.split(),
    "config_cisco_ios_adapter": """
        COMMAND DIFF_COMMAND IDENTITY_COMMANDS IMAGE_FAMILY LIVE_DIFF PLATFORM POLICY_DESCRIPTOR
        PREVIOUS_PROFILES PROFILE STARTUP_COMMAND TESTED assess firmware_record firmware_support metadata
        native_diff_status read_command verify_identity version_identity
    """.split(),
    "config_cisco_nxos_adapter": """
        COMMAND ComparisonRedactor DIFF_COMMAND IDENTITY_COMMANDS InterfaceDefaultsRedactor LIVE_DIFF PLATFORM
        POLICY_DESCRIPTOR PREVIOUS_PROFILES PROFILE STARTUP_COMMAND TESTED TESTED_NAME VISIBILITY assess
        firmware_support metadata native_diff_status read_command verify_identity
    """.split(),
    "config_cisco_xe_adapter": """
        COMMAND DIFF_COMMAND IDENTITY_COMMANDS IDENTITY_MAX_BYTES IMAGE_FAMILY LIVE_DIFF PLATFORM
        POLICY_DESCRIPTOR PREVIOUS_PROFILES PROFILE STARTUP_COMMAND TESTED VISIBILITY assess firmware_record
        firmware_support metadata native_diff_status read_command verify_identity version_identity
    """.split(),
    "log_cisco": """
        EOS_SEVERITIES _HELPER_NOTE _IOS_LOG_PAGER _IOS_LOG_SEVERITY _IOS_LOG_TIMESTAMP _NXOS_LOG_ENTRY
        _NXOS_LOG_IFACE _NXOS_MONTHS _XE_CLOCK_DATE _XE_LOG_BUFFER _XE_LOG_ENTRY _XE_LOG_INTERFACE _XE_MONTHS
        _xe_log_clock _xe_log_stamp ios_log_warnings nxos_log_history nxos_logging_info xe_log_history
    """.split(),
    "sanitize_cisco": """
        _IOS_COMMAND_START _LOG_CISCO_KEY_TYPE _LOG_CISCO_KEY_WRAP _LOG_CISCO_KEY_WRAP_MAC _LOG_CISCO_SNMP_USER
        _LOG_CISCO_SNMP_USER_START _LOG_CISCO_TRAILING_KEY _LOG_COMMAND_CREDENTIAL
        _LOG_COMMAND_TRAILING_CREDENTIAL _LOG_NXOS_AUDIT _LOG_NXOS_CREDENTIAL
    """.split(),
    "sanitize_cisco_mgmt": """
        NXOS_SNMP_COMMUNITY_NOTE _IOS_MGMT_ADDR _IOS_MGMT_DNS _IOS_MGMT_HEX_ID _IOS_MGMT_NAME _IOS_MGMT_PAGER
        _IOS_MGMT_PATTERNS _IOS_MGMT_REFUSAL _IOS_MGMT_REMOTE_HEADER _IOS_MGMT_REMOTE_ROW _IOS_MGMT_REQUIRED
        _IOS_MGMT_ROWS _IOS_MGMT_TIME _IOS_RADIUS_COUNTER _NXOS_SNMP_BLOCK_START _NXOS_SNMP_KNOWN_HEADER
        _NXOS_SNMP_LABELLED _NXOS_SNMP_NAME _NXOS_SNMP_ROLE_NOTICE _NXOS_SNMP_SECTION_HEADING
        _NXOS_SNMP_SECTION_RULE _NXOS_SNMP_STATUS_LINE _NXOS_SNMP_VALUE_LINE _NX_G95_AAA_COUNTER
        _NX_G95_AAA_GROUP _NX_G95_AAA_STATS _NX_G95_DATE _NX_G95_DNS_HEADER _NX_G95_DNS_VRF_HEADER
        _NX_G95_DNS_VRF_SERVER _NX_G95_HOST_ROW _NX_G95_IPS _NX_G95_LINE _NX_G95_LINES _NX_G95_NAME _NX_G95_PAGER
        _NX_G95_REQUIRED _NX_G95_SESSION_COUNT _NX_G95_SESSION_HEADER _NX_G95_SESSION_ROW _NX_G95_SNMP_COUNTER
        _NX_G95_SYNTAX _NX_G95_USERS_HEADER _NX_G95_USER_DATE _mask_nxos_snmp_cell _nxos_community_block_known
        _nxos_community_block_labelled _nxos_dns_addresses nxos_management_output redact_access_session_redirect
        redact_ios_management redact_nxos_snmp_communities redact_short_nxos_community_values
    """.split(),
}

# Digests of the released descriptors, including their original class names.
DIGESTS = {
    "cisco_ios": ("9b698faea14bf35b398fbd86d2276d8a74be361478d66790156bb7bb08b5f8c2",
                  "44f7dd56b33b39331dea01211b73a8c283dcbeb4fbc1e7ada0734b2871ecdd97"),
    "cisco_xe": ("abedd7e2470d53d46091833364b48aa124c0869b27c40a388851c03ab6fe09f8",
                 "36c8e620ce460145feb0a87deba91a9ccc2a5b409f8512352da4863036364e68"),
    "cisco_nxos": ("fdd24cbfd096f453b1c7dd7ed64233784fd45ccbcf50ba5eef08e8a25a923bbc",
                   "9ab051f9f2e4b22ef5f81099874a800807305dc49025edde19f5c483db04e7c3"),
}
CS = "netops_core.plugins.cs."


def _dependency(name, **members):
    if find_spec(name) is None:
        module = sys.modules[name] = ModuleType(name)
        vars(module).update(members)
        return module
    return import_module(name)


def _configuration(layers, syntax, identity, hcfg):
    from netops_core import formats
    from netops_core.config_limits import ConfigurationLimits
    from netops_core.secret_classes import SECRET_CLASS_REDACTION_VERSION

    ios = layers.config_cisco_ios
    projection = layers.config_cisco_projection
    host = SimpleNamespace(configuration=SimpleNamespace(ConfigurationRedactionError=formats.ConfigurationRedactionError))
    budget = Mock()
    ios.bind(host, _budget=budget)
    assert ios.ConfigurationRedactionError is host.configuration.ConfigurationRedactionError
    assert ios.ConfigurationBudgetError is formats.ConfigurationBudgetError
    assert ios.ConfigurationRefusedError is formats.ConfigurationRefusedError
    assert ios.ContentBuilder is projection.ContentBuilder is formats.ContentBuilder
    assert ios.HiddenRecords is formats.HiddenRecords
    assert ios.ConfigurationLimits is ConfigurationLimits
    limits = ConfigurationLimits()
    masker = Mock(open=False)
    masker.command.side_effect = lambda text: (text, 0)
    with patch.object(syntax, "Masker", return_value=masker) as make:
        stream = ios.StreamRedactor((), "all", limits=limits)
        make.assert_called_once_with("ios", ())
        assert stream.limits is limits
        stream.feed(b"interface Ethernet1/1\n description sample\nend\n")
        used = stream._memory()
        content, hidden, count = stream.finish()
        assert len(hidden) == count == 0
        budget.assert_called_once_with(used)
    charge = Mock()
    projection.bind(_budget=charge)
    selected, matches = projection.select(content, "cisco_ios", "interface", ())
    assert matches == 1 and list(selected.lines()) == [b"interface Ethernet1/1\n", b" description sample\n"]
    charge.assert_called_once_with(content.memory_bytes + content.total)

    nx = layers.config_cisco_nxos_adapter
    first = nx.PROFILE
    nx.bind(REDACTION_VERSION=SECRET_CLASS_REDACTION_VERSION)
    assert nx.PROFILE == first
    assert nx.ConfigurationRefusedError is formats.ConfigurationRefusedError
    assert nx.NXOS_MARKER is hcfg.config_indented__NXOS_MARKER
    for cls in (nx.ComparisonRedactor, nx.InterfaceDefaultsRedactor):
        assert issubclass(cls, hcfg.config_indented__NxosStreamRedactor)
    for name in ("IDENTITY_MAX_BYTES", "firmware_record", "line_count", "version_identity"):
        assert getattr(nx, name) is getattr(identity, name)
    for platform, (current, previous) in DIGESTS.items():
        adapter = getattr(layers, "config_" + platform + "_adapter")
        assert adapter.PLATFORM == platform
        assert adapter.read_command("all", True, False) == "show running-config"
        assert adapter.PROFILE == f"{platform}-full-{SECRET_CLASS_REDACTION_VERSION}:{current}"
        assert adapter.PREVIOUS_PROFILES == (f"{platform}-full-1:{previous}",)
    xe = _dependency(CS + "identity.cisco_identity", is_ios_xe=Mock())
    with patch.object(xe, "is_ios_xe", return_value=False) as identify:
        with pytest.raises(ValueError, match="configuration identity could not be verified"):
            layers.config_cisco_xe_adapter.version_identity("header\r\nnext")
        identify.assert_called_once_with("header\nnext")


def _logs(log):
    catalog = _dependency(CS + "read.query_catalog.cisco", xe_log_window=Mock(), nxos_log_window=Mock())
    slots = _dependency(CS + "read.family_cisco_slots", _canonical_cisco_ios_interface=Mock(),
                        _canonical_cisco_xe_interface=Mock())
    window = datetime(2020, 1, 1), datetime(2020, 1, 2)
    for platform in ("cisco_ios", "cisco_xe"):
        parameters = {"interface": "Ethernet1"}
        with (patch.object(catalog, "xe_log_window", return_value=window) as dates,
              patch.object(slots, "_canonical_" + platform + "_interface") as canonical):
            log.xe_log_history("", parameters, {}, "empty", profile=platform)
            dates.assert_called_once_with(parameters)
            canonical.assert_called_once_with("Ethernet1", False)
    parameters = {"count": "5", "severity": "warnings"}
    with patch.object(catalog, "nxos_log_window", return_value=None) as dates:
        event = "2020 Jan 1 11:12:13 %LINK-4-UP: up\n"
        text, coverage = log.nxos_log_history(event + event.replace("-4-", "-5-"), parameters, "ok")
        dates.assert_called_once_with(parameters)
        assert text == event and coverage["matched_events"] == 1


def _management(mgmt, hcfg):
    from netops_core.disclosure import sanitize_rules

    values = Mock(side_effect=lambda text, *patterns: text)
    mgmt.bind(_mask_log_values=values)
    assert mgmt.strip_terminal_controls is sanitize_rules.strip_terminal_controls
    assert mgmt._LOG_QUOTED is sanitize_rules._LOG_QUOTED
    mgmt._mask_nxos_snmp_cell("sample row")
    values.assert_called_once_with("sample row", mgmt._NXOS_SNMP_FIRST_CELL)
    mgmt.nxos_management_output("ssh_server", "ssh version 2 is enabled")
    values.assert_called_with("ssh version 2 is enabled", mgmt._CISCO_MGMT_CREDENTIAL)
    with patch.object(hcfg, "sanitize___mask_logged_command", return_value="masked") as command:
        line = "snmp-server host"
        assert mgmt._mask_nxos_snmp_cell(line) == "masked"
        command.assert_called_once_with(line, "cisco_nxos")
        mgmt.redact_ios_management("lines", "sample")
        command.assert_called_with("sample", "cisco_xe")


def _check(order):
    from netops_core import plugins, registry
    from netops_core.api import Family

    syntax = _dependency("netops_core.disclosure.secret_syntax_indented", REDACTED="<REDACTED>", Masker=Mock())
    identity = _dependency(CS + "identity.nxos_config", IDENTITY_MAX_BYTES=65536, firmware_record=Mock(),
                           line_count=Mock(), version_identity=Mock())
    hcfg = _dependency(CS + "read.hcfg", config_indented__NXOS_MARKER=syntax.REDACTED,
                       config_indented__NxosStreamRedactor=type("Base", (), {}), sanitize___mask_logged_command=Mock())
    if order == "direct":
        for name in NAMES:
            import_module(CS + "read." + name)
    modules = {name: registry.layer(Family.CISCO, "read." + name) for name in NAMES}
    layers = SimpleNamespace(**modules)
    rules = layers.sanitize_cisco
    rules.bind(_SECRET_TYPE="synthetic")
    assert rules._LOG_COMMAND_TRAILING_CREDENTIAL.fullmatch("password synthetic sample")["value"] == "sample"
    for name, module in modules.items():
        assert module is import_module(CS + "read." + name)
        for member in NAMES[name]:
            assert hasattr(module, member), (name, member)
    assert sum(map(len, NAMES.values())) == 150
    _configuration(layers, syntax, identity, hcfg)
    _management(layers.sanitize_cisco_mgmt, hcfg)
    _logs(layers.log_cisco)
    assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
    assert not [m for m in sys.modules if m.startswith("netops_core.plugins.") and not (m + ".").startswith(CS)]
    assert not plugins._ROLES and "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
    for name, module in modules.items():
        direct = import_module(CS + "read." + name)
        assert module is direct
        attr = NAMES[name][0]
        with patch.object(direct, attr, object()):
            assert getattr(module, attr) is getattr(direct, attr)
        with patch.object(module, attr, object()):
            assert getattr(direct, attr) is getattr(module, attr)


@pytest.mark.parametrize("order", [pytest.param("registry", id="core"), pytest.param("direct", id="helper")])
def test_isolated_layers(order):
    subprocess.run([sys.executable, "-B", __file__, order], check=True, timeout=120)


if __name__ == "__main__":
    _check(sys.argv[1])
