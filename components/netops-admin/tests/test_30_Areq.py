"""Admin rules at the native Cisco layer boundary."""

import importlib
import inspect
import json
import re
import shutil
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import registry
from netops_core.api import Family

NAMES = """
config__ACCOUNT_LIST_PLATFORMS config__CISCO_OPT_IN config__FIRMWARE_PLATFORMS config__OPT_IN_TABLES
config__PLATFORM_NAMES config___device gate__CLI_COMMANDS profiles__ACTIONS profiles__CISCO_EXEC_ACTIONS
profiles__KEY_ONLY_TABLES profiles__PLATFORM_NAMES profiles__SECRET_ALPHABETS profiles___check_role_profiles
profiles___checked_profiles profiles__check_secret_profiles profiles__family_rule profiles__parse_profile
readiness__IDENTITY_PROBES readiness___clear_versions readiness___operations readiness__gate_operations
request__REQUEST_OPS request__canonical_value
""".split()


def test_clean_import():
    script = """
import sys
from netops_core import plugins, registry
from netops_core.api import Family

layer = registry.layer(Family.CISCO, "plan.areq")
assert layer.__name__ == "netops_core.plugins.cs.plan.areq"
assert not set(sys.argv[1:]) - vars(layer).keys()
assert not set(sys.modules).intersection({"netops_admin", "netops_helper", "netops_auditor"})
assert {m for m in sys.modules if m.startswith("netops_core.plugins.")} == {
    "netops_core.plugins.cs", "netops_core.plugins.cs.plan", layer.__name__}
assert "cs" in plugins.PACKAGE_NAMES and "PACKAGES" not in vars(plugins) and not plugins._ROLES
"""
    subprocess.run([sys.executable, "-B", "-c", script, *NAMES], check=True, timeout=60)


def substitute(monkeypatch, path, **members):
    package, _, name = path.rpartition(".")
    module = ModuleType(path)
    vars(module).update(members)
    monkeypatch.setitem(sys.modules, path, module)
    monkeypatch.setattr(importlib.import_module(package), name, module, raising=False)
    return module


@pytest.fixture
def cs(monkeypatch):
    from netops_admin import plugin_host, profiles

    layer = registry.layer(Family.CISCO, "plan.areq")
    prefix = layer.__name__.rsplit(".", 2)[0] + "."
    platforms = ("ios", "iosxe", "nxos")
    rules = substitute(monkeypatch, prefix + "adapter.family_cisco_profile_rules", PLATFORMS=platforms,
                       OPT_IN_PLATFORMS={"ipsec-tunnel": (platforms[:2], "Cisco IOS or Cisco IOS XE")})
    monkeypatch.setattr(profiles, "_FAMILY_RULES", {})
    substitute(monkeypatch, prefix + "plan.cisco_accounts", USER="local-account")
    ports = substitute(monkeypatch, prefix + "plan.cisco_port_settings", PLATFORMS=platforms,
                       TABLES=("interface",), attributes=Mock(return_value={"description"}))
    identity = substitute(monkeypatch, prefix + "adapter.cisco_identity", TABLES=("local-account",),
                          supports=Mock(return_value=True))
    substitute(monkeypatch, prefix + "plan.cisco_snmp_profile", USER="snmp-user", USER_SLOTS=("b", "a"))
    routing = substitute(monkeypatch, prefix + "plan.cisco_routing", profile_keys=Mock(return_value=set()))
    ios = substitute(monkeypatch, prefix + "plan.ios", PLATFORMS=platforms[:2], ETHERNET=re.compile(r"Gi[0-9]+"),
                     canonical_address=Mock(return_value="ios"), CLEAR_FIRMWARE={"arp": ("image",)},
                     WIRELESS_CLIENT="client", WIRELESS_FIRMWARE=())
    nxos = substitute(monkeypatch, prefix + "plan.nxos", ETHERNET=re.compile(r"Eth[0-9]+"),
                      canonical_address=Mock(return_value="nxos"), BOUNCE_TABLE="bounce")
    substitute(monkeypatch, prefix + "adapter.nxos_clear", FIRMWARE=("image",))
    values = substitute(monkeypatch, "netops_admin.switch_values", vlan_numbers=Mock(return_value={2, 3}),
                        vlan_text=Mock(return_value="2-3"))
    accounts = Mock()
    accounts.supports.side_effect = lambda platform, table: table == "local-account"
    accounts.secret_slot.return_value = "password"
    host = SimpleNamespace(admin_accounts=accounts, profiles=profiles)
    converting = plugin_host.converting
    monkeypatch.setattr(plugin_host, "converting", lambda: converting(host_supplier=lambda: host))
    return SimpleNamespace(layer=layer, rules=rules, platforms=platforms, ports=ports, identity=identity,
                           routing=routing, ios=ios, nxos=nxos, values=values, accounts=accounts)


def test_parameters_and_declarations(cs):
    from netops_admin import config, gate, profiles, readiness, request, slots

    def parameters(fn):
        return [(p.name, p.kind, p.default) for p in inspect.signature(fn).parameters.values()]

    for symbol in NAMES:
        module, _, name = symbol.partition("__")
        part = getattr(cs.layer, symbol)
        if inspect.isfunction(part):
            original = getattr(importlib.import_module("netops_admin." + module), name)
            assert parameters(part) == parameters(original)
    assert profiles.CISCO_EXEC_ACTIONS is cs.layer.profiles__CISCO_EXEC_ACTIONS
    assert request.REQUEST_OPS[-2:] == ("checkpoint", "upgrade")
    assert cs.layer.config__OPT_IN_TABLES == ("cisco-boot", "cisco-checkpoint", "cisco-upgrade")
    assert config.ACCOUNT_LIST_PLATFORMS[2:5] == cs.platforms
    assert profiles.PLATFORM_NAMES["nxos"] == "Cisco NX-OS"
    assert (slots.SECRET_CREATE, slots.SECRET_REMOVE) == ("secret-create", "secret-remove")
    assert readiness.IDENTITY_PROBES["nxos"] == ("interface", "Ethernet1/1")
    commands = list(gate.CLI_COMMANDS)
    start = commands.index("backup-eos")
    assert commands[start:start + 7] == ["backup-eos", "backup-nxos", "backup-xe", "backup-xe-status",
                                        "backup-unseal", "backup-ios", "backup-ios-status"]
    assert all(gate.CLI_COMMANDS[name] == gate.NOT_GATED for name in commands[start:start + 7])


def test_profile_sources_once(cs, tmp_path, monkeypatch):
    from netops_admin import profiles

    role, plugin, other = (tmp_path / name for name in ("role", "plugin", "other"))
    role.mkdir()
    other.mkdir()
    source = cs.layer.profiles___checked_profiles()
    shutil.copytree(source, plugin)
    files = sorted(plugin.glob("*.json"))
    shutil.copy(files[0], role)
    (role / "other.json").write_text("{}")
    monkeypatch.setattr(profiles, "_role_directory", lambda: role)
    monkeypatch.setattr(cs.layer, "profiles___checked_profiles", lambda: plugin)
    monkeypatch.setattr(profiles, "family_rule", lambda *args: lambda layer: other)
    monkeypatch.setattr(profiles.plugin_host, "profile_files", lambda: [(p.name, None, None, p) for p in files[:2]])
    entries = profiles.profile_sources()
    assert [row[0] for row in entries] == sorted(["other.json", *(p.name for p in files)])
    assert all(path.parent == plugin for name, _, _, path in entries if name != "other.json")
    assert all(path.read_bytes() == (source / name).read_bytes() for name, _, _, path in entries
               if name != "other.json")
    (role / files[0].name).write_text("{}")
    with pytest.raises(profiles.ProfileError, match="more than one profile directory"):
        profiles.profile_sources()


def test_profile_rules_and_host(cs, monkeypatch):
    from netops_admin import profiles

    assert profiles.family_rule("ios", "OPT_IN_PLATFORMS") is cs.rules.OPT_IN_PLATFORMS
    assert profiles.family_rule("nxos", "unknown", "default") == "default"
    source = cs.layer.profiles___checked_profiles() / "ios-local-account.json"
    document = json.loads(source.read_text())
    events = []
    account = Mock(side_effect=lambda: events.append("key") or "key")
    monkeypatch.setattr(profiles, "_eos", SimpleNamespace(
        profiles__SECRET_ALPHABETS=profiles._eos.profiles__SECRET_ALPHABETS,
        profiles__parse_profile=lambda data: events.append("eos"),
        profiles__account_key=account, profiles__secret_update=lambda data: events.append("update")))
    profile = profiles.parse_profile(document)
    assert events == ["eos", "key", "update"]
    assert cs.accounts.mock_calls == [call.supports("ios", "local-account"),
                                      call.secret_slot("ios", "local-account", "update")]
    cs.layer.profiles__check_adapter(profile, source, profiles._require)
    cs.identity.supports.assert_called_once_with("ios", "local-account")
    cs.routing.profile_keys.return_value = {("ios", "missing")}
    with pytest.raises(profiles.ProfileError, match="missing scoped Cisco profiles"):
        profiles._check_role_profiles({})
    cs.routing.profile_keys.assert_called_once_with()


def test_catalog_validation_order(cs, monkeypatch):
    from netops_admin import profiles

    events = []
    source = cs.layer.profiles___checked_profiles() / "ios-syslog-host.json"
    monkeypatch.setattr(profiles, "profile_sources", lambda: [(source.name, None, None, source)])
    monkeypatch.setattr(profiles, "family_answer", lambda platform, rule, *a, **kw: events.append(rule))
    monkeypatch.setattr(cs.ports, "TABLES", ("syslog-host",))
    cs.ports.attributes.side_effect = lambda *a: events.append("attributes") or set()
    with pytest.raises(profiles.ProfileError, match="Cisco port profile and adapter disagree"):
        profiles._checked_profiles.__wrapped__()
    assert events[-1] == "check_isolated_update"
    cs.ports.TABLES = ()
    cs.identity.TABLES = ("syslog-host",)
    cs.identity.supports.side_effect = lambda *a: events.append("identity") or True
    monkeypatch.setattr(profiles, "_junos", SimpleNamespace(
        profiles__parse_profile=lambda *a: None, profiles__check_target=lambda *a: None,
        profiles__check_role_profiles=lambda p, error: events.append("junos")))
    cs.routing.profile_keys.side_effect = lambda: events.append("routing") or set()
    monkeypatch.setattr(profiles, "check_secret_profiles", lambda p: events.append("secrets"))
    monkeypatch.setattr(profiles, "fabric_engine_domains", lambda: ())
    assert list(profiles._checked_profiles.__wrapped__()) == [("ios", "syslog-host")]
    assert events[-6:] == ["check_isolated_update", "identity", "check_contract", "routing", "junos", "secrets"]


def test_secret_check_order(cs, monkeypatch):
    from netops_admin import profiles

    events = []
    rules = {"RegistryError": ValueError, "secret_writes": lambda p: p,
             "check_registered_secrets": lambda p: events.append("registered")}
    monkeypatch.setattr(profiles, "family_rule", lambda platform, rule: rules[rule])
    monkeypatch.setattr(profiles, "family_answer", lambda platform, rule, *args, **kw: events.append("family"))
    for name in ("_eos", "_junos"):
        monkeypatch.setattr(profiles, name, SimpleNamespace(
            profiles__check_secret_profiles=lambda *a, name=name: events.append(name)))
    profiles.check_secret_profiles({("ios", "snmp-user"): ("a", "b"), ("ios", "local-account"): ("password",),
                                    ("exos", "other"): ()})
    assert events == ["family", "family", "_eos", "family", "_eos", "_junos", "registered"]
    assert cs.accounts.mock_calls == [call.supports("ios", "local-account"),
                                      call.secret_slot("ios", "local-account", "update"), call.supports("exos", "other")]
    with pytest.raises(ValueError, match="both secret slots"):
        profiles.check_secret_profiles({("ios", "snmp-user"): ("a",)})
    with pytest.raises(ValueError, match="local identity profile"):
        profiles.check_secret_profiles({("nxos", "local-account"): ()})


def test_device_checks(cs, monkeypatch):
    from netops_admin import config
    from netops_admin.errors import Rejected

    events = []
    for name in ("config__opt_in", "config__platforms", "config___device", "config__diagnostic_ports"):
        fn = getattr(cs.layer, name)
        monkeypatch.setattr(cs.layer, name, lambda *args, fn=fn: events.append(fn.__name__) or fn(*args))
    data = dict(platform="ios", address="example.invalid", host_key_fingerprint="SHA256:" + "A" * 43,
                vault="/vault", credential="writer", check_credential="reader", firmware="image", accounts=["owner"],
                opt_in=["cisco-boot", "ipsec-tunnel"], protected={"interface": ["Gi1"]}, isolated_diagnostic_ports=["Gi2"])
    assert config._device("example", data).isolated_diagnostic_ports == ("Gi2",)
    assert events == ["config__opt_in", "config__opt_in", "config__platforms", "config___device",
                      "config__diagnostic_ports"]
    for change, field in (({"protected": {}}, "protected"), ({"isolated_diagnostic_ports": ["Gi2", "Gi2"]},
                                                             "isolated_diagnostic_ports"),
                          ({"platform": "exos"}, "opt_in")):
        with pytest.raises(Rejected) as caught:
            config._device("example", {**data, **change})
        assert caught.value.diagnostic[0] == "config.devices[]." + field


def test_request_order_and_refusals(cs, monkeypatch):
    from netops_admin import request
    from netops_admin.errors import Rejected, VALUE_INVALID

    events = []
    monkeypatch.setattr(request, "family_answer", lambda *a: events.append(a))
    monkeypatch.setattr(request, "_junos", SimpleNamespace(request__address=lambda *a: events.append("junos")))
    attribute = SimpleNamespace(name="next-hop")
    for platform, target in (("ios", cs.ios), ("iosxe", cs.ios), ("nxos", cs.nxos)):
        assert request.canonical_value(attribute, "address", platform) == target.canonical_address.return_value
        target.canonical_address.assert_called_with("next-hop", "address")
    assert not events
    attribute.name = "voice-vlan"
    with pytest.raises(Rejected, match="voice-vlan") as error:
        request.canonical_value(attribute, 4095, "ios")
    assert error.value.reason_codes == [VALUE_INVALID]
    attribute.type, attribute.minimum, attribute.maximum = "integer", 1, 4094
    assert request.canonical_value(attribute, 42, "ios") == "42"
    assert events == [("ios", "canonical_address", "ios", "voice-vlan", "42"), "junos"]
    attribute.name = "allowed-vlans"
    for platform in ("eos", "nxos"):
        assert request.canonical_value(attribute, "3,2", platform) == "2-3"
    assert cs.values.vlan_numbers.call_args_list == [call("3,2")] * 2
    assert cs.values.vlan_text.call_args_list == [call({2, 3})] * 2


def test_readiness_order(cs, monkeypatch):
    from netops_admin import readiness

    events = []
    monkeypatch.setattr(readiness.audit_gate, "own", lambda platform, name: events.append(name))
    monkeypatch.setattr(readiness, "_profiles", lambda platform: [
        ("bounce", SimpleNamespace(action="port-bounce")), ("cycle", SimpleNamespace(action="cycle"))])
    monkeypatch.setattr(readiness.oneshot, "kind", lambda profile, platform: events.append(profile.action) or True)
    assert readiness._operations("nxos", None) == {"bounce": "port-bounce (with a safeguard)",
                                                  "cycle": "cycle (one-shot, without a safeguard)"}
    assert events == ["table_operations", "port-bounce", "cycle", "enabled_operations"]
    monkeypatch.setattr(readiness, "_eos", SimpleNamespace(readiness__clear_versions=lambda: events.append("eos") or {}))
    assert readiness._clear_versions("iosxe") == {"clear arp": ("image",), "clear client": ()}
    assert events[-1] == "clear_versions"
    monkeypatch.setattr(readiness, "_profiles", lambda platform: [])
    monkeypatch.setattr(readiness, "_listed_support", lambda *a: events.append(a))
    assert readiness.gate_operations("nxos", "build") == {"clear": (readiness.gate.CLEAR, None)}
    assert events[-3:] == ["clear_versions", "eos", ("nxos", "build", ("image",))]
