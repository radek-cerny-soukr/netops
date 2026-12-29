"""Cisco read policy and reservation contracts with native layers."""

import importlib
import importlib.util
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from netops_core import plugins, registry
from netops_core.api import Family


EXPORTS = """
auth__ADMIN_BOUNDED_PLATFORMS
auth__TargetAuth__decode
configuration___identity_metadata_platforms
configuration___other_line_diff_platforms
configuration___rule_modules
configuration___version_modules
inventory__ADMIN_BOUNDED_PLATFORMS
inventory__CONFIG_ONLY_ADMIN_PROFILES
inventory___checked_role_boundary
inventory__ios_management_read_only
inventory__section
proxy__Proxy___auth_context
proxy__Proxy___authorize
proxy__Proxy___rate_cost
proxy__Proxy___role_rate_cost
proxy__Proxy___validate_role_arguments
proxy__Proxy__request
proxy___CANONICAL_MEMBERSHIP_KINDS
proxy___CONFIG_FAMILIES
proxy___CONFIG_PLATFORMS
proxy___OTHER_TOOLS
proxy___ROLE_PATTERNS
proxy___ROLE_TEMPLATE_KINDS
proxy___ROLE_TOOLS
proxy___SLOT_RULES
proxy___STARTUP_DIFF_READS
proxy___SWITCH_ROUTING_SELECTOR_ERRORS
proxy___TRIAGE_HEALTH_IDENTITY
proxy___TRIAGE_PORT_KINDS
proxy___VENDOR_INTERFACE_CANONICALIZERS
proxy___WIFI_TRIAGE_PROFILES
proxy___config_branch
proxy___config_diff_mode
proxy_sanitize__CISCO_SECRET
proxy_sanitize__CISCO_TYPED_SECRET
proxy_sanitize___CISCO_SECRET_AFTER_CR
proxy_sanitize___CISCO_SECRET_SUFFIX
proxy_sanitize___INLINE_CISCO_ENABLE_SECRET
proxy_sanitize___proxy_rules
proxy_sanitize___replace_cisco_secret
proxy_sanitize___sanitize_text
read_policy__LOG_WINDOW_KINDS
read_policy___CANONICAL_MEMBERSHIP_KINDS
read_policy___KIND_INVENTORY
read_policy___LOG_WINDOW_LIMITS
read_policy___NETWORK_LOG_COMMANDS
read_policy___TOKEN_PATTERNS
read_policy___VENDOR_INTERFACE_CANONICALIZERS
read_policy___valid_log_window_value
read_policy___validate_query_catalogs
read_policy___validate_query_command
read_policy___validate_slot
read_policy__render_read_query
""".split()


def test_import():
    script = """
import sys
from netops_core import registry, plugins
from netops_core.api import Family

layer = registry.layer(Family.CISCO, "read.proxy")
assert all(hasattr(layer, name) for name in sys.argv[1:])
assert "cs" in plugins.PACKAGE_NAMES
assert not plugins._ROLES and "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
assert {name for name in sys.modules if name.startswith("netops_core.plugins.")} == {
    "netops_core.plugins.cs", "netops_core.plugins.cs.read", layer.__name__}
"""
    assert len(set(EXPORTS)) == 53
    subprocess.run([sys.executable, "-B", "-c", script, *EXPORTS], check=True, timeout=90)


def _dependency(name):
    return registry.layer(Family.CISCO, "read." + name)


def _services(cs):
    catalog = _dependency("query_catalog.cisco")
    rules = _dependency("family_cisco_config_rules")
    from netops_helper import auth, inventory, configuration

    services = configuration.configuration_rules().services
    assert services.TargetAuth is auth.TargetAuth
    assert services.INCOMPARABLE is configuration.INCOMPARABLE
    assert services._budget is configuration._budget
    assert services.profile_redaction_version is configuration.profile_redaction_version
    assert configuration._rule_modules()[3].rules is rules
    assert list(configuration._version_modules())[1:4] == ["cisco_ios", "cisco_xe", "cisco_nxos"]
    services._budget(0)
    for platform, (name,) in cs.configuration___version_modules.items():
        missing = ModuleNotFoundError(name=cs.__package__ + "." + name)
        with patch.object(rules, "version_module", side_effect=missing) as resolve:
            assert services.profile_redaction_version(platform, "") == 1
            resolve.assert_called_once_with(name)
        with patch.object(rules, "version_module", side_effect=ModuleNotFoundError(name="dependency")):
            with pytest.raises(ModuleNotFoundError):
                services.profile_redaction_version(platform, "")
    assert inventory.CONFIG_ONLY_ADMIN_PROFILES == {"exos", "cisco_nxos"}
    assert set(cs.inventory__ADMIN_BOUNDED_PLATFORMS) <= inventory.ADMIN_BOUNDED_PLATFORMS & auth.ADMIN_BOUNDED_PLATFORMS
    bounded = inventory.ADMIN_BOUNDED_ROLE
    for platform in ("cisco_ios", "cisco_xe"):
        context = SimpleNamespace(ssh_platform=platform, account_role=bounded, enabled_queries=("unknown",),
                                  read_inventory={}, sftp_roots=(), snmp_usm=None)
        with pytest.raises(auth.AuthenticationContextError, match="supported diagnostic queries"):
            cs.auth__TargetAuth__decode(context, AuthenticationContextError=auth.AuthenticationContextError)
    with pytest.raises(inventory.RoleError, match="supported diagnostic queries"):
        cs.inventory__section("target", "cisco_xe", bounded, (), {}, ADMIN_BOUNDED_ROLE=bounded,
                              RoleError=inventory.RoleError)
    assert inventory.ios_management_read_only((catalog.XE_LOG_HISTORY,), (), {"interfaces": ("Gi1/1",)}, None)
    assert not inventory.ios_management_read_only((), (), {}, None)


def _order(cs):
    _dependency("family_cisco_policy")
    slots = _dependency("family_cisco_slots")
    family = _dependency("family_cisco_proxy")
    from netops_helper import inventory, proxy, read_policy, proxy_sanitize

    assert proxy._CISCO_CANONICALIZERS is read_policy._CISCO_CANONICALIZERS is slots._CISCO_CANONICALIZERS
    assert proxy._CONFIG_FAMILIES == (
        (proxy._extreme.CONFIG_PLATFORMS, proxy._extreme.config_adapter),
        (family.CONFIG_PLATFORMS, family.config_adapter), *proxy._ar._CONFIG_FAMILIES, *proxy._ju._CONFIG_FAMILIES)
    assert list(proxy._ROLE_TOOLS.schemas) == ["vpc_compare", "triage_port", "triage_nxos_path"]
    host = SimpleNamespace(read_policy=SimpleNamespace(validate_slot=read_policy._validate_slot))
    assert cs.read_policy___validate_slot("Gi1/1", "interface", host=host) == "Gi1/1"
    with pytest.raises(ValueError):
        cs.read_policy___validate_slot("invalid interface", "interface", host=host)
    assert read_policy._validate_slot("128", "etherchannel_group_id") == "128"
    assert read_policy._validate_slot("1000", "nxos_log_count") == "1000"
    with pytest.raises(ValueError):
        read_policy._validate_slot("1001", "nxos_log_count")
    assert proxy_sanitize._proxy_rules("enable secret 5 example", (), True) == "enable secret 5 <REDACTED>"
    section = SimpleNamespace(catalog_platform=lambda: "cisco_xe", enabled_queries=("version",),
                              ssh_platform="cisco_xe", account_role="read-only", read_inventory={}, egress={})
    args = {"platform": "cisco_xe", "query": "version"}
    checks = Mock()
    with (patch.object(proxy._ruckus, "authorize_account", checks.account),
          patch.object(family, "authorize_account", checks.bounded),
          patch.object(proxy._extreme, "authorize_query", checks.extreme),
          patch.object(proxy._ju, "_authorize", checks.junos),
          patch.object(family, "authorize_query", checks.cisco),
          patch.object(proxy._costs, "authorize_query", checks.fortinet),
          patch.object(proxy._ju, "check_log_window", checks.log),
          patch.object(family, "check_xe_log_window", checks.xe),
          patch.object(family, "check_nxos_log_window", checks.nxos),
          patch.object(proxy._extreme, "check_log_window", checks.exos)):
        proxy.Proxy._authorize_tool("ssh_read", args, None, section)
    assert [name for name, *_ in checks.mock_calls] == [
        "account", "bounded", "extreme", "junos", "cisco", "fortinet", "log", "xe", "nxos", "exos"]
    checks.bounded.assert_called_once_with("ssh_read", args, section, ADMIN_BOUNDED_ROLE=inventory.ADMIN_BOUNDED_ROLE)
    checks.cisco.assert_called_once_with("cisco_xe", "version", section)
    checks.xe.assert_called_once_with("cisco_xe", "version", {})
    checks.nxos.assert_called_once_with("cisco_xe", "version", {})
    costs = Mock()
    with (patch.object(proxy._costs, "rate_cost", costs.ft),
          patch.object(proxy._extreme, "rate_cost", costs.xt),
          patch.object(proxy._ruckus, "rate_cost", costs.ru),
          patch.object(proxy._ju, "_role_rate_cost", costs.ju),
          patch.object(family, "rate_cost", costs.cs)):
        costs.ft.return_value = costs.xt.return_value = costs.ru.return_value = costs.ju.return_value = None
        costs.cs.return_value = 2
        assert proxy.Proxy._rate_cost("ssh_read", None, section, args) == 2
    assert [name for name, *_ in costs.mock_calls] == ["ft", "xt", "ru", "ju", "cs"]
    costs.cs.assert_called_once_with("ssh_read", args, section)
    for platform, cost in (("cisco_ios", 5), ("cisco_xe", 5), ("cisco_nxos", 7)):
        diff = dict(platform=platform, base_snapshot="startup", other_snapshot="running")
        assert proxy._config_diff_mode(diff) == "startup_running"
        assert proxy.Proxy._rate_cost("config_diff", None, section, diff) == cost
    from netops_helper import tables

    target = cs.__package__ + ".tables"
    if importlib.util.find_spec(target) is None:
        sys.modules[target] = SimpleNamespace(tables__NXOS_VRF_TABLE_QUERIES=tables.NXOS_VRF_TABLE_QUERIES)
    with patch.object(tables, "request", side_effect=[ValueError(), ValueError(), ValueError(), None]) as request:
        proxy.Proxy._validate_role_arguments("switch_read", {"table": "dhcp_binding"}, None)
    assert [call.args[0] for call in request.call_args_list] == ["cisco_nxos", "cisco_ios", "cisco_xe", "fortinet"]
    with patch.object(cs, "proxy_rules", side_effect=ModuleNotFoundError):
        with pytest.raises(proxy.PolicyScopeError):
            proxy.Proxy._authorize_tool("ssh_read", args, None, section)
        with pytest.raises(proxy.PolicyScopeError):
            proxy.Proxy._rate_cost("ssh_read", None, section, args)
    original = registry.layer

    def missing(family, name):
        if family is Family.CISCO and name == "read.proxy":
            raise KeyError((family, name))
        return original(family, name)

    with patch.object(registry, "layer", missing):
        with pytest.raises(proxy.PolicyScopeError):
            proxy.Proxy._authorize_tool("ssh_read", args, None, section)
        with pytest.raises(proxy.PolicyScopeError):
            proxy.Proxy._rate_cost("ssh_read", None, section, args)


@pytest.mark.parametrize("case", ["services", "order"])
def test_skeleton(case):
    subprocess.run([sys.executable, "-B", __file__, case], check=True, timeout=90)


if __name__ == "__main__":
    assert "cs" in plugins.PACKAGE_NAMES
    {"services": _services, "order": _order}[sys.argv[1]](registry.layer(Family.CISCO, "read.proxy"))
    assert Family.CISCO in registry.native_families()
