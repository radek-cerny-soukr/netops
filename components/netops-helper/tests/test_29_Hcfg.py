"""Configuration and log contracts for the native families."""

import re
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest


def check_arista():
    from netops_core.plugins.ar.read import hcfg as rules

    assert rules.block_line("eof", "EOF", "EOF")
    assert not rules.block_line("eof", " EOF", "EOF")
    assert not rules.block_line("eof", "EOF ", "EOF")
    assert rules.block_line("heredoc", "  END  ", "END")
    assert not rules.block_line("heredoc", "\tEOF", "EOF")
    assert not rules.block_line("banner", "EOF", "EOF")
    assert issubclass(rules.EosComparisonRedactor, rules.EosStreamRedactor)

    profile = "arista_eos"
    family, = rules._rule_modules()
    assert family.PLATFORMS == rules._OTHER_LINE_DIFF_PLATFORMS == rules._IDENTITY_METADATA_PLATFORMS == {profile}
    adapter = family.version_module(rules._VERSION_MODULES[profile][0])
    assert adapter.POLICY_DESCRIPTOR[1] == "config_indented.EosStreamRedactor"
    assert adapter.POLICY_DESCRIPTOR[3] == rules.EOS_MARKER
    assert family.version_module("config_junos_adapter") is None
    assert rules._MOVED_PARTS == ("eos_management_status",)
    assert rules._OTHER_LOG_QUERIES[profile] == {"log_messages", *rules.EOS_LOG_WINDOW_QUERIES}
    assert rules._UNPARSED_LINES_COVERAGE == {(profile, name): "log_summary"
                                               for name in ("log_messages_last", "log_messages_range")}

    first = "Mar  1 08:00:00 node proc: %LINEPROTO-4-CHANGE: Line protocol on Interface Ethernet1 up\n"
    peer = ('Mar  1 08:00:01 node proc: %LLDP-5-ADD: LLDP neighbor with chassisId other '
            'and portId "Ethernet1" added on interface Ethernet2\n')
    second = first.replace("08:00:00", "08:00:02")
    text, count = rules.eos_filter_log_interface(first + peer + "odd line\n" + second, "Ethernet1")
    assert text == first + second and count == 1 and count.lines == ("odd line",)
    levels = tuple(map(str, range(8)))
    result = rules.eos_log_summary(text, len(first), len(text), unreadable=count,
                                   EOS_SEVERITIES=levels, _HELPER_NOTE=re.compile("note"))
    assert result["total_messages"] == result["by_severity"]["4"] == 2
    assert [entry["time"] for entry in result["entries"]] == ["Mar  1 08:00:02"]
    assert result["state"] == "incomplete" and result["unparsed_lines_text"] == ["odd line"]


def check_juniper():
    from netops_core.plugins.ju.read import hcfg as rules

    family, = rules._rule_modules()
    profiles = {"juniper_junos", "juniper_junos_els"}
    assert family.PLATFORMS == rules.JUNOS_PLATFORMS == profiles
    assert rules._OTHER_LINE_DIFF_PLATFORMS == rules._IDENTITY_METADATA_PLATFORMS == profiles
    assert family.version_module("config_arista_eos_adapter") is None
    counts = ("added_lines", "removed_lines", "hidden_added_lines", "hidden_removed_lines", "unparsed_lines")
    for profile in profiles:
        adapter = family.version_module(rules._VERSION_MODULES[profile][0])
        family.snapshot_profile(adapter.PROFILE)
        with pytest.raises(ValueError, match="invalid configuration profile"):
            family.snapshot_profile(adapter.PROFILE + "x")
        assert "log_interactive_commands" in rules._OTHER_LOG_QUERIES(frozenset())[profile]
        mask = Mock(return_value="masked")
        assert rules._mask_logged_command("body", profile, _mask_log_values=mask) == "masked"
        mask.assert_called_once_with("body", rules._LOG_JUNOS_CREDENTIAL)
        assert rules._strict_comparison(profile, {"origin": "device"})
        assert not rules._strict_comparison(profile, {"origin": "snapshot"})
        result = dict(platform=profile, untrusted_device_output="original", added_lines=99, identical=True)
        projection = SimpleNamespace(text="+é", refused=None, unparsed_lines=0,
                                     provenance=[SimpleNamespace(kind="hidden")])
        with patch.object(rules.disclosure_strict, "project", return_value=projection):
            def compare(limit):
                return rules._device_comparison(result, limit, DEVICE_COUNTS=counts)

            assert compare(3)["hidden_added_lines"] == 1 and not compare(3)["identical"]
            large = compare(2)
            assert large["missing"] == ["difference_too_large"] and "untrusted_device_output" not in large
            projection.refused = "invalid"
            refused = compare(3)
            assert refused["strict_refused"] == "invalid" and refused["missing"] == ["difference_unverified"]
            assert not set(counts).intersection(refused) and "identical" not in refused
            projection.text = "a" * (adapter.DIFF_MAX_BYTES + 1)
            assert compare(len(projection.text))["missing"] == ["difference_too_large"]
    assert not rules._strict_comparison("cisco_nxos", {"origin": "device"})
    assert rules._mask_logged_command("body", "other", _mask_log_values=None) == "body"
    assert rules.redact_junos_sa_keys("Key: sample\nState: up") == "Key: <REDACTED>\nState: up"
    expected = {"a": {"query": "vlans"}, "b": {"query": "mac_table"}}
    args = {"table": "mac_entry"}
    assert list(rules.admit([{}], "juniper_junos_els", args, expected)) == ["a"]
    assert not rules.admit([], "juniper_junos_els", args, expected)
    assert not rules.admit([{}], "juniper_junos", args, expected)
    assert not rules.admit([{}], "juniper_junos_els", {}, expected)


def check_host():
    from netops_core import registry
    from netops_core.api import Family
    from netops_helper import config_indented as host
    from netops_helper import sanitize

    eos = registry.layer(Family.ARISTA, "read.hcfg")
    junos = registry.layer(Family.JUNIPER, "read.config_junos_adapter")
    for grammar, base in ((eos.EosStreamRedactor, host._MaskingStreamRedactor),
                          (eos.EosComparisonRedactor, host._MaskingStreamRedactor),
                          (junos.JunosSetRedactor, host._IndentedStreamRedactor)):
        bound = host.bind_redactor(grammar)
        assert bound is host.bind_redactor(grammar) and bound.__bases__ == (grammar, base)
        assert bound._BLANK is host._BLANK and bound.ConfigurationRefusedError is host.ConfigurationRefusedError
    capture = host.bind_redactor(eos.EosComparisonRedactor)((), "all", limits=None, command="show running-config")
    capture.feed(b"\n! Command: show running-config\r\n! device: node (model, EOS-1)\r\n")
    capture.feed(b"banner login\n EOF\n")
    assert capture._block == "eof"
    capture.feed(b"EOF\ncomment\n EOF \nend\n")
    assert capture._block is None
    text, _, _ = capture.finish()
    assert text.page(0, text.total)[0] == "banner login\n EOF\nEOF\ncomment\n EOF \nend\n"
    assert capture._masker is None
    stream = host.bind_redactor(junos.JunosSetRedactor)(("sample",), "all")
    stream.feed(b"\nset version 1\n")
    stream.finish()
    assert stream._masker.known == ()
    denied = host.bind_redactor(junos.JunosSetRedactor)(("sample",), "all")
    with pytest.raises(host.ConfigurationRefusedError):
        denied.feed(b"set system /* ACCESS-DENIED */;\n")
    assert denied._masker.known == ()
    with patch.object(sanitize, "_fortinet_snmp_sections", return_value=None):
        value = "snmp { community sample { } }"
        start = value.index("sample")
        assert (start, start + len("sample"), "community") in sanitize._snmp_spans(value)
    assert sanitize.eos_management_status("other", "unchanged") == "unchanged"
    assert sanitize.eos_management_status("radius", "Shared key: sample") == "Shared key: <REDACTED>"


@pytest.mark.parametrize("case", ["ar", "ju", "registry", "host"])
def test_clean_process(case):
    subprocess.run([sys.executable, "-B", __file__, case], check=True, timeout=120)


if __name__ == "__main__":
    from netops_core import plugins
    from netops_core.api import Family

    case = sys.argv[1]
    if case == "registry":
        assert tuple(package.FAMILY.value for package in plugins.PACKAGES) == ("ft", "xt", "lx", "ru", "ar", "ju", "cs")
        assert {package.FAMILY for package in plugins.PACKAGES} == set(Family)
    elif case == "host":
        check_host()
    else:
        (check_arista if case == "ar" else check_juniper)()
        assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
        assert all(m.split(".")[2] == case for m in sys.modules if m.startswith("netops_core.plugins."))
    if case != "host":
        assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
