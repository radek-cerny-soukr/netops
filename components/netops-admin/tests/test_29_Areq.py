"""Inventory, profile, readiness and request decisions in isolation."""

import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_core import api
from netops_core.plugins.ar.plan import areq as eos
from netops_core.plugins.ju.plan import areq as junos


# These tests use no Admin runtime or catalog. Keep the suite's autouse fixtures
# from loading those dependencies.
@pytest.fixture
def profiles_loaded_once():
    """No role profiles to cache."""


@pytest.fixture
def approval_off_unless_set():
    """No role approval mode to change."""


@pytest.mark.parametrize("family", ["ar", "ju"])
def test_rules_load_in_isolation(family):
    script = f"""
import sys
from netops_core import plugins
from netops_core.plugins.{family}.plan import areq

assert areq.readiness__IDENTITY_PROBES
assert not {{"netops_admin", "netops_helper", "netops_auditor"}}.intersection(sys.modules)
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not plugins._ROLES
assert {{name for name in sys.modules if name.startswith("netops_core.plugins.")}} == {{
    "netops_core.plugins.{family}", "netops_core.plugins.{family}.plan", areq.__name__
}}
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def require(condition, message, **diagnostic):
    if not condition:
        raise ValueError(message, diagnostic)


def test_inventory_uses_the_host_integer_check_and_refusal_fields():
    assert eos.config__boot_wait({}, lambda *args, **kw: (args, kw)) == (
        (900, "eos_boot_wait_seconds", 60, 1800), {"field": "config.devices[].eos_boot_wait_seconds"})
    with pytest.raises(ValueError) as error:
        eos.config__device({"platform": "ios", "eos_boot_wait_seconds": 60}, require)
    assert error.value.args == ("eos_boot_wait_seconds is an EOS field",
                                {"field": "config.devices[].eos_boot_wait_seconds", "code": "platform"})
    assert not junos.config__opt_in({"platform": "ios"}, "sw", "cisco-boot", require)
    assert junos.config__opt_in({"platform": "junos"}, "sw", "radius-target", require)
    with pytest.raises(ValueError) as error:
        junos.config__opt_in({"platform": "ios"}, "sw", "system-reboot", require)
    assert error.value.args == ("device sw: system-reboot is a Junos table",
                                {"field": "config.devices[].opt_in", "code": "opt-in"})


@pytest.mark.parametrize(("timer", "margin", "field"), [(599, 239, "safeguard_seconds"),
                                                       (600, 239, "confirm_margin_seconds")])
def test_junos_timer_check_order(timer, margin, field):
    junos.config__timers({"platform": "ios"}, "sw", timer, margin, require)
    junos.config__timers({"platform": "junos"}, "sw", 600, 240, require)
    with pytest.raises(ValueError) as error:
        junos.config__timers({"platform": "junos"}, "sw", timer, margin, require)
    assert error.value.args[1] == {"field": "config.devices[]." + field, "code": "integer"}


def test_profile_checks_keep_the_table_and_slot_scope():
    assert eos.profiles__parse_profile({"platform": "eos", "table": "syslog-host"})
    assert not eos.profiles__parse_profile({"platform": "ios", "table": "syslog-host"})
    alphabet = junos.profiles__SECRET_ALPHABETS["junos-token"]
    assert alphabet.fullmatch("a-b") and not alphabet.fullmatch("-a")
    junos.profiles__check_target(True, {"ref": SimpleNamespace(type="secret-ref", writes="secret")},
                                 "secret-ref", require)
    with pytest.raises(ValueError, match="Junos AAA targets require one secret slot"):
        junos.profiles__check_target(True, {}, "secret-ref", require)


def test_eos_vlan_callbacks_and_unicode_scope():
    calls = []

    def numbers(value):
        calls.append(value)
        return {10, 11}

    def text(values):
        calls.append(values)
        return "10-11"

    assert eos.request__allowed_vlans("eos", "allowed-vlans")
    assert not eos.request__allowed_vlans("nxos", "allowed-vlans")
    assert eos.request__canonical_value("11,10", numbers, text) == "10-11"
    assert calls == ["11,10", {10, 11}]
    assert eos.request__UNICODE_TEXT == {("eos", "description")}


def test_junos_address_members_and_description():
    assert junos.request__address("junos", "name-servers", ["2001:db8::B", "192.0.2.1"]) == "2001:db8::b 192.0.2.1"
    assert junos.request__address("ios", "name-servers", []) is None
    assert junos.request__canonical_value("junos", "members", ["ge-0/0/1"])
    assert not junos.request__canonical_value("ios", "members", None)
    with pytest.raises(api.Rejected) as error:
        junos.request__canonical_value("junos", "members", ["ge-0/0/1"] * 2)
    assert error.value.reasons == ["Junos members must be a list of distinct physical Ethernet ports"]
    assert error.value.reason_codes == [api.VALUE_INVALID]
    assert junos.request__description(SimpleNamespace(type="text"), "junos", "description")
    junos.request__text_value("Přípojka")
    with pytest.raises(api.Rejected) as error:
        junos.request__text_value("unsafe?")
    assert error.value.reason_codes == [api.VALUE_INVALID]


def test_other_devices_need_no_junos_query_or_failover():
    assert junos.readiness__IDENTITY_PROBES == {"junos": ("interface", "ge-0/0/0")}
    assert eos.readiness__IDENTITY_PROBES == {"eos": ("interface", "Ethernet1")}
    device = SimpleNamespace(platform="ios")
    assert junos.readiness__remote_checks(device, "1", pytest.fail, pytest.fail) is None
    assert junos.readiness__result(device, "1", "srx") is None
    device.platform = "junos"
    assert junos.readiness__remote_checks(device, None, pytest.fail, pytest.fail) is None
    assert junos.readiness__result(device, "1", "ex9214") is None
