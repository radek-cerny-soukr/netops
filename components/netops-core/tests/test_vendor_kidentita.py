"""Contract checks for the identity layers and their shared callers."""

import runpy
import subprocess
import sys

import pytest

from netops_core import platforms, port_protection as ports, prompt, registry, tested
from netops_core.api import Family
from netops_core.config.audit_policy import PolicyAdapter, PolicyFacts


@pytest.mark.parametrize(("platform", "model", "expected"), [
    ("fortinet", " FortiGate-80F-POE ", "FGT80FPOE"),
    ("fortios", "FortiGate-VM64", "FGVM64"),
    ("fortios", "fortiwifi-40f", "FWF40F"),
    ("fortiadc", "FortiGate-VM64", "FORTIGATE-VM64"),
    ("fortiswitch", "FortiGate-VM64", "FORTIGATE-VM64"),
    ("fortiextender", "  ", None),
])
def test_model_key_preserves_display_and_build_width(platform, model, expected):
    identity = platforms.device_identity(platform, "v2.3.4,Build 0056", model)
    assert (identity.version, identity.build, identity.model) == ("2.3.4", "0056", model)
    assert identity.key == ("fortinet", identity.os, "2.3.4", "0056", expected)


def test_build_and_case_are_specific_to_the_os():
    identity = platforms.device_identity("extreme_exos", "Release-A")
    assert identity.version == "Release-A"
    assert identity.key == ("extreme", "exos", "release-a", platforms.NO_BUILD, None)
    assert platforms.device_identity("linux", "Release-A").key[2] == "Release-A"
    for os in ("exos", "linux", "ruckus_zoneflex"):
        with pytest.raises(ValueError, match="this OS has no separate build"):
            platforms.device_identity(os, build="01")
    assert platforms.device_identity("voss", "Release-A").key[2:4] == ("Release-A", None)
    assert platforms.device_identity("fortios", "v2.3.4").key[2:4] == ("2.3.4", None)
    assert platforms.device_identity("fortios", "v2.3.4", build="01").key[2:4] == ("v2.3.4", "01")
    for version in ("192.0.2.5 BUILD 06", "192.0.2.5.06"):
        assert platforms.device_identity("ruckus_unleashed", version).key[2:4] == ("192.0.2.5", "06")
    assert platforms.device_identity("ruckus_unleashed", "192.0.2.5").build is None


def test_product_check_requires_exactly_one_valid_record_and_matching_hardware():
    status = "Version: FortiGate-VM64 v2.3.4,build0056,release\r\n"
    assert platforms.version_record(status) == ("FortiGate-VM64", "2.3.4", "0056")
    assert platforms.require_identity("fortinet", status) == "fortios"
    for bad in (None, "", status + status, status + "Version: n/a", status.replace("0056", "056")):
        with pytest.raises(platforms.VersionRecordError, match="exactly one well-formed Version record"):
            platforms.version_record(bad)
        with pytest.raises(platforms.PlatformError, match="did not return one exact Version record"):
            platforms.require_identity("fortios", bad)
    with pytest.raises(platforms.PlatformError, match="the live device is not a fortiadc product"):
        platforms.require_identity("fortiadc", status)


@pytest.mark.parametrize(("platform", "valid", "invalid"), [
    ("exos", "9999:1", "01:1"),
    ("fortios", "s12345678901:Port999", "S12345678901:port0"),
    ("fabric_engine", "0/2/3", "0/2/0"),
    ("eos", "Et2/1-3", "Et2/3-1"),
    ("ios", "Gi1/1", "Gi1/1-2/3"),
    ("junos", "ge-0/0/1.2", "ge-0/0/1.123456"),
])
def test_policy_and_precheck_selectors(platform, valid, invalid):
    adapter = PolicyAdapter(platform, PolicyFacts(frozenset(), {}, "certificate", 1, None))
    assert adapter.valid_protected_port(valid)
    assert not adapter.valid_protected_port(invalid)
    assert ports.port_protected(platform, valid, [valid])


def test_port_selection_keeps_physical_aliases_and_exact_composite_keys():
    for key, name in (("0/2", "0/2/3"), ("0/2/3", "0/2")):
        assert ports.port_protected("fabric_engine", key, [name])
        assert not ports.port_protected("exos", key, [name])
    assert not ports.port_protected("fabric_engine", "0/2/3", ["0/2/4"])
    assert not ports.port_protected("fabric_engine", "0/2", ["0/2/0"])
    assert ports.port_protected("fortios", "S12345678901:port1", ["s12345678901:PORT1"])
    assert not ports.port_protected("fortios", "S12345678901:port1", ["S12345678902:port1"])
    assert ports.port_protected("eos", "Ethernet2/2.1", ["Et2/1-3"])
    assert ports.port_name("eos", "E2.1") == "ethernet2"
    assert ports.port_name("other", " E2.1 ") == "e2.1"
    with pytest.raises(KeyError, match="other"):
        ports.valid_protected_port("other", "E2")


@pytest.mark.parametrize("context", ["config", "config-if 1/2", "router-ospf", "mgmt:oob", "vxlan:123", "route-map"])
def test_prompt_context_and_control_bytes(context):
    marker = f"edge-1:2({context})# "
    body = "\x1b[32mvalue\x1b[0m\r\ninside edge-1:2# data\r\n"
    text = marker + body + marker
    assert prompt.cleaned(text, "voss").encode() == body.encode()
    assert prompt.cleaned(text, "unknown") == text
    assert prompt.cleaned(marker + body + "edge-1:2#", "fabric_engine") == body + "edge-1:2#"
    assert prompt.prefix("fabric engine") is prompt.prefix("vsp")


def test_zoneflex_trailing_prompt_can_differ_but_embedded_data_survives():
    body = "get version\nvalue rkscli: \n"
    assert prompt.cleaned("rkscli: " + body + "\r\x1b[Jrkscli:\t", "ruckus_zoneflex") == body
    assert prompt.cleaned("rkscli: " + body + "rkscli: value", "ruckus_zoneflex") == body + "rkscli: value"
    assert prompt.cleaned("edge # " + body + "other # ", "fortinet") == body + "other # "


def test_complete_connection_sequence_and_standalone_types():
    outside = runpy.run_path(tested.__file__)["VERIFIED_FIRMWARE"]
    assert repr(list(outside.items())) == repr(list(tested.VERIFIED_FIRMWARE.items()))
    rows = registry.tested_identities()
    for os, entries in outside.items():
        expected = tuple((None, item) if isinstance(item, str) else item for item in entries)
        assert tuple((row.model, row.build) for row in rows if row.os == os and row.function is None) == expected
        assert tuple((row.model, row.build) for row in tested.identities(os)) == expected
    builds = registry.layer(Family.CISCO, "identity.tested_builds")
    for os, pairs in builds.CONNECTION.items():
        assert all(model is None for model, _ in pairs)
        assert outside[os] == tuple(build for _, build in pairs)


def test_imports_wait_for_the_first_identity_request():
    script = """
import runpy, sys
from netops_core import platforms, port_protection, prompt, tested
assert runpy.run_path(tested.__file__)["VERIFIED_FIRMWARE"]
assert prompt.prefix("linux") is None
assert not any(name.startswith("netops_core.plugins.") for name in sys.modules)
assert prompt.prefix("voss")
assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {"xt"}
assert not any(name.startswith("netops_core.plugins.xt.plan") for name in sys.modules)
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=60)
