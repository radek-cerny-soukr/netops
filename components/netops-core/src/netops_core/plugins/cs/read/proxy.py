"""Cisco contributions to Helper enrollment, read validation, authorization and reservation.

The role owns the shared checks and their order. Resolve sibling layers only when
the corresponding rules are requested, including before plugin activation.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from netops_core.read import proxy_contract as contract


auth__ADMIN_BOUNDED_PLATFORMS = ("cisco_ios", "cisco_xe")
inventory__ADMIN_BOUNDED_PLATFORMS = (*auth__ADMIN_BOUNDED_PLATFORMS, "cisco_nxos")
inventory__CONFIG_ONLY_ADMIN_PROFILES = ("cisco_nxos",)


def inventory___checked_role_boundary(platform, platforms):
    return platform not in platforms


def inventory__ios_management_read_only(queries, roots, read_inventory, snmp_credential):
    """Limit privileged IOS enrollment to fixed reads and optional log interface scope."""
    from .query_catalog.cisco import IOS_ADMIN_READS, XE_LOG_HISTORY

    populated = {name for name, values in read_inventory.items() if values}
    allowed_inventory = {"interfaces"} if XE_LOG_HISTORY in queries else set()
    return (bool(queries) and set(queries) <= IOS_ADMIN_READS and not roots
            and populated <= allowed_inventory and snmp_credential is None)


def inventory__section(where, platform, role, queries, read_inventory, *, ADMIN_BOUNDED_ROLE, RoleError):
    from .query_catalog.cisco import IOS_XE_ADMIN_READS

    if platform == "cisco_xe" and role == ADMIN_BOUNDED_ROLE and (
        set(queries) - IOS_XE_ADMIN_READS or (not queries and "read" not in read_inventory.get("config_access", ()))
    ):
        raise RoleError("%s: an IOS XE admin-bounded account is limited to supported diagnostic queries" % where)


def check_ios_account(where, platform, role, queries, roots, read_inventory, snmp_credential, *,
                      ADMIN_BOUNDED_ROLE, RoleError, _field):
    if platform == "cisco_ios" and role == ADMIN_BOUNDED_ROLE:
        with _field("helper.account_role"):
            if not inventory__ios_management_read_only(queries, roots, read_inventory, snmp_credential):
                raise RoleError("%s: an IOS admin-bounded account is limited to supported diagnostic queries" % where)


def auth__TargetAuth__decode(result, *, AuthenticationContextError):
    from .query_catalog.cisco import IOS_XE_ADMIN_READS

    if result.ssh_platform == "cisco_xe" and result.account_role == "admin-bounded" and (
        set(result.enabled_queries) - IOS_XE_ADMIN_READS or
        (not result.enabled_queries and "read" not in result.read_inventory.get("config_access", ()))
    ):
        raise AuthenticationContextError("an IOS XE admin-bounded account is limited to supported diagnostic queries")
    if result.ssh_platform == "cisco_ios" and result.account_role == "admin-bounded" and not (
        inventory__ios_management_read_only(result.enabled_queries, result.sftp_roots, result.read_inventory, result.snmp_usm)
    ):
        raise AuthenticationContextError("an IOS admin-bounded account is limited to supported diagnostic queries")


configuration___version_modules = {
    'cisco_ios': ('config_cisco_ios_adapter',),
    'cisco_xe': ('config_cisco_xe_adapter',),
    'cisco_nxos': ('config_cisco_nxos_adapter',),
}
configuration___other_line_diff_platforms = ('cisco_ios', 'cisco_xe', 'cisco_nxos')
configuration___identity_metadata_platforms = ('cisco_ios', 'cisco_xe', 'cisco_nxos')


@dataclass(frozen=True, slots=True)
class ConfigurationServices:
    TargetAuth: type
    INCOMPARABLE: str
    _budget: Callable
    profile_redaction_version: Callable


@dataclass(frozen=True, slots=True)
class _ConfigurationRules:
    """Keep the supplied callbacks out of the family rule lookup namespace."""

    rules: object
    services: ConfigurationServices
    version_module: Callable

    def __getattr__(self, name):
        return getattr(self.rules, name)

    @staticmethod
    def missing_version_layer(name, missing):
        return (any(name in names for names in configuration___version_modules.values())
                and missing == __package__ + "." + name)


def configuration___rule_modules(rules, *, TargetAuth, INCOMPARABLE, _budget, profile_redaction_version,
                                  version_module):
    services = ConfigurationServices(TargetAuth, INCOMPARABLE, _budget, profile_redaction_version)
    return _ConfigurationRules(rules, services, version_module)


proxy_sanitize___CISCO_SECRET_SUFFIX = r"(?:enable\s+)?(?:secret|password)(?:\s+\d+)?\s+)\S+"
proxy_sanitize__CISCO_SECRET = re.compile(r"(?im)^([^\S\n]*" + proxy_sanitize___CISCO_SECRET_SUFFIX)
proxy_sanitize___CISCO_SECRET_AFTER_CR = re.compile(r"(?i)(?<=\r)([^\S\r\n]*" + proxy_sanitize___CISCO_SECRET_SUFFIX)


def proxy_sanitize___INLINE_CISCO_ENABLE_SECRET(_LINE_CREDENTIAL):
    return re.compile(
        r"(?i)(?<=[\t#>])(enable[ \t]+(?:secret|password)(?:[ \t]+\d+(?=[ \t]+\S))?[ \t]+)"
        + _LINE_CREDENTIAL
    )


# The value after a secret/password type word, a level or an algorithm (verification): EOS
# `enable password sha512 $6$...`, IOS `enable secret level 15 5 $1$...`, IOS XE
# `enable algorithm-type scrypt secret ...`. It hides only the value token (the hash or
# password after the type), like CISCO_SECRET: what follows on the line stays (verification).
# A later rule of the 1.0.8 chain that took text after an anchor inside the value keeps what
# it hid hidden through the floor of the 1.0.8 proxy and the product (_sanitize_text, see the
# review). A numeric type alone is left to CISCO_SECRET, which is kept verbatim (1.0.6
# floor), runs afterwards and still hides its first token. The response chain computes its
# 1.0.8 floor without this rule (typed=False, sanitize._proxy_1_0_8).
def proxy_sanitize__CISCO_TYPED_SECRET(_SECRET_WORD_TYPE):
    return re.compile(
        r"(?im)((?:^|(?<=\r)|(?<![^\s#>])(?=enable[ \t]))[^\S\n]*"
        r"(?:enable[ \t]+(?P<algorithm>algorithm-type[ \t]+\S+[ \t]+)?)?(?:secret|password)"
        r"(?:[ \t]+(?P<level>level)[ \t]+\d+)?(?:[ \t]+(?:(?P<word>" + _SECRET_WORD_TYPE + r")|\d+(?=[ \t]+\S)))?[ \t]+)"
        r"(?(word)|(?(level)|(?(algorithm)|(?!))))\S+"
    )


def proxy_sanitize___replace_cisco_secret(match, *, _PASSWORD_AFTER_SET, _COMMUNITY_AFTER_SNMP):
    prefix = match.group(1)
    value = match[0][len(prefix):].lower()
    if value in {":", "="}:
        return match[0]
    if value == "set" and _PASSWORD_AFTER_SET.match(match.string, match.end()):
        return match[0]
    if (("\n" in prefix or "\r" in prefix) and value in {"snmp", "snmp-server"}
            and _COMMUNITY_AFTER_SNMP.match(match.string, match.end())):
        return match[0]
    return prefix + "<REDACTED>"


def proxy_sanitize___sanitize_text(plain, CISCO_TYPED_SECRET):
    return CISCO_TYPED_SECRET.search(plain)


def proxy_sanitize___proxy_rules(value, typed, changed, *, sub, ENABLE_CRYPT_VALUE, _replace_value,
                                 CISCO_TYPED_SECRET, _replace_typed, _INLINE_CISCO_ENABLE_SECRET,
                                 _replace_credential, _replace_cisco_secret):
    if typed:
        typed_value = sub(ENABLE_CRYPT_VALUE, _replace_value, value)
        typed_value = sub(CISCO_TYPED_SECRET, _replace_typed, typed_value)
        typed_value = sub(_INLINE_CISCO_ENABLE_SECRET, _replace_credential, typed_value)
        if changed is not None and str.__str__(typed_value) != str.__str__(value):
            changed.append(True)
        value = typed_value
    value = sub(proxy_sanitize__CISCO_SECRET, _replace_cisco_secret, value)
    value = sub(proxy_sanitize___CISCO_SECRET_AFTER_CR, _replace_cisco_secret, value)
    return value


def _policy():
    from . import family_cisco_policy

    return family_cisco_policy


def read_policy___LOG_WINDOW_LIMITS(policy):
    return policy.LOG_WINDOW_LIMITS


def read_policy___VENDOR_INTERFACE_CANONICALIZERS(slots):
    return slots._CISCO_CANONICALIZERS


read_policy___CANONICAL_MEMBERSHIP_KINDS = frozenset({"cisco_ios_interface", "cisco_ios_physical_interface", "cisco_ios_switchport", "cisco_xe_switchport"})


# Contributions separated by insertion point in the shared dictionaries.
read_policy___TOKEN_PATTERNS = {
    "nxos_image_name": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,123}\.bin"),
    "nxos_acl_name": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}"),
}
_AP_PATTERNS = {
    "c9800_ap_name": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"),
}
read_policy___KIND_INVENTORY = {"nxos_acl_name": None, "nxos_image_name": None}
_CHANNEL_INVENTORY = {"vpc_id": None, "etherchannel_group_id": None}
_AP_INVENTORY = {"c9800_ap_name": None}
_LOG_INVENTORY = {"nxos_log_count": None, "log_severity": None, "log_date": None, "log_time": None}
read_policy___NETWORK_LOG_COMMANDS = {
    "cisco_ios": frozenset({"show logging"}),
    "cisco_xe": frozenset({"show logging"}),
    "cisco_nxos": frozenset({"show logging last 200", "show logging last {count}", "show logging info"}),
}
read_policy__LOG_WINDOW_KINDS = ("nxos_log_count", "log_severity", "log_date", "log_time")


def read_policy___validate_slot(value: str, kind: str, *, lookup_only: bool = False, host=None, policy_host=None) -> str | None:
    """Readers pass their host for full validation. Helper asks only for the family step."""
    if host is not None:
        return host.read_policy.validate_slot(value, kind, lookup_only=lookup_only)
    _canonical_decimal = contract.canonical_decimal
    if kind == "etherchannel_group_id":
        if len(value) <= 3 and _canonical_decimal(value, 1, 128) is not None:
            return value
        raise ValueError("invalid typed etherchannel_group_id value")
    return _policy().validate_slot(value, kind, lookup_only=lookup_only, host=policy_host)


def refuse_reserved(value, kind):
    return _policy().refuse_reserved(value, kind)


def read_policy___validate_query_command(policy, platform, inspected):
    return policy.reviewed_show(platform, inspected)


def read_policy___validate_query_catalogs(policy, platform, name, query):
    return policy.prompt_allowed(platform, name, query)


def required_log_filters(policy, platform, name, query):
    return policy.required_log_filters(platform, name, query)


def reviewed_log_filters(policy, platform, name, query):
    return policy.reviewed_log_filters(platform, name, query)


def read_policy___valid_log_window_value(value, kind, LOG_SEVERITIES):
    if kind == "log_severity":
        return value in LOG_SEVERITIES


def read_policy__render_read_query(platform, query_name, rendered):
    return _policy().render(platform, query_name, rendered)


proxy___CANONICAL_MEMBERSHIP_KINDS = read_policy___CANONICAL_MEMBERSHIP_KINDS
proxy___ROLE_PATTERNS = _AP_PATTERNS
proxy___ROLE_TEMPLATE_KINDS = ("vpc_id", "etherchannel_group_id")
_NXOS_ACL = "nxos_acl_name"
_NXOS_IMAGE = "nxos_image_name"
TEMPLATE_KINDS = (*proxy___ROLE_TEMPLATE_KINDS, _NXOS_ACL, _NXOS_IMAGE)
_COMPARE = "vpc_compare"
_PATH = "triage_nxos_path"
proxy___OTHER_TOOLS = (_COMPARE, _PATH)
proxy___ROLE_TOOLS = contract.ToolFamily(
    long_tools=frozenset({_PATH}),
    schemas={
        "vpc_compare": (frozenset({"targets", "vpc_id"}), frozenset()),
        "triage_nxos_path": (frozenset({"target", "interface", "address"}), frozenset()),
    },
    options={"triage_routing": frozenset({"vrf", "sla_id"})},
    hints={
        "vrf": "vrf is one enrolled IOS or NX-OS VRF name",
        "address_family": "address_family is ipv4 or ipv6 for NX-OS route, bgp_peer or ospf_neighbor",
    },
)
proxy___SWITCH_ROUTING_SELECTOR_ERRORS = {
    'vrf applies only to IOS and IOS XE neighbor_l3 and NX-OS L3 tables': 'vrf',
}


_TOPOLOGY_COMMANDS = {"cisco_ios": 21, "cisco_xe": 25, "cisco_nxos": 21}


def command_cap(tool: str, platform: str) -> int | None:
    """Maximum commands for one live topology target, including identity checks."""
    return _TOPOLOGY_COMMANDS.get(platform) if tool == "topology" else None


def proxy_rules():
    from . import family_cisco_proxy

    return family_cisco_proxy


def proxy___CONFIG_PLATFORMS(rules):
    return rules.CONFIG_PLATFORMS


def proxy___CONFIG_FAMILIES(rules):
    return proxy___CONFIG_PLATFORMS(rules), rules.config_adapter


def proxy___STARTUP_DIFF_READS(rules):
    return rules.STARTUP_DIFF_READS


def proxy___TRIAGE_HEALTH_IDENTITY(rules):
    return rules.TRIAGE_IDENTITY


def proxy___TRIAGE_PORT_KINDS(rules):
    return rules.TRIAGE_PORT_KINDS


def proxy___WIFI_TRIAGE_PROFILES(rules):
    return rules.WIFI_TRIAGE_PROFILES


proxy___SLOT_RULES = read_policy___VENDOR_INTERFACE_CANONICALIZERS
proxy___VENDOR_INTERFACE_CANONICALIZERS = proxy___SLOT_RULES


def proxy___config_diff_mode():
    return proxy_rules().STARTUP_DIFF_READS


def proxy___config_branch(name, section_value):
    return proxy_rules().projects_sections(name) and section_value != "all"


_SECTION_HINT = "Use interface, interface NAME, vlan or vlan ID"
_INCLUDE_HINT = "Omit include_all or set it to false for a Cisco section"
_DEFAULTS_HINT = "Defaults require a named NX-OS Ethernet interface"
_APPROVE_HINT = "Approve a whole configuration capture"


def proxy__Proxy___validate_role_arguments(tool, normalized, *, valid, valid_alias):
    return proxy_rules().validate_arguments(tool, normalized, valid=valid, valid_alias=valid_alias)


def guess_platform(table, normalized):
    from .tables import tables__NXOS_VRF_TABLE_QUERIES as NXOS_VRF_TABLE_QUERIES

    return ('cisco_nxos' if table in NXOS_VRF_TABLE_QUERIES or table == 'dhcp_binding'
            or normalized.get('vrf') is not None or normalized.get('address_family') is not None else 'cisco_ios')


def table_candidates(table, guessed):
    return proxy_rules().table_candidates(table, guessed)


def proxy__Proxy___authorize(tool, args, section, *, ADMIN_BOUNDED_ROLE):
    rules = proxy_rules()
    rules.authorize_account(tool, args, section, ADMIN_BOUNDED_ROLE=ADMIN_BOUNDED_ROLE)
    return rules


def check_runbook_arguments(tool, args, argument_error):
    if tool == "triage_routing" and (args.get("vrf") is not None or args.get("sla_id") is not None):
        raise argument_error("vrf/sla_id", "vrf and sla_id apply to Cisco triage_routing")
    if tool == "triage_flow" and args.get("interface") is not None:
        raise argument_error("interface", "interface applies to Cisco triage_flow")


def location_reader(section):
    from .hwifi import locate__c9800_reader

    return locate__c9800_reader(section)


def proxy__Proxy___auth_context(rate_cost, tool, rest_token, section, tool_args, *, c9800_location):
    return rate_cost(tool, rest_token, section, tool_args, c9800_location=c9800_location)


def proxy__Proxy___rate_cost(role_rate_cost, tool, rest_token, section, args, c9800_location):
    return role_rate_cost(tool, rest_token, section, args, c9800_location)


def proxy__Proxy___role_rate_cost(tool, args, section, *, normalization=None):
    # Only the plan of triage_nxos_path compares port names.
    services = {"normalization": normalization} if tool == _PATH else {}
    return proxy_rules().rate_cost(tool, args, section, **services)


def ap_read_cost(profile, section, c9800_location):
    return (sum(query in section.enabled_queries for query in ("cdp_neighbor_interface", "power_inline_detail"))
            + sum(query in section.enabled_queries for query in ("interface_errors", "interface_details"))
            if c9800_location and profile in proxy_rules().AP_PORT_PROFILES and "switch" in section.device_types else 0)


def switch_read_cost(profile, table, args, section):
    return proxy_rules().switch_read_cost(profile, table, args, section)


def secondary_vlan_query(profile):
    from .hport import port_vlan___campus

    return "interfaces" if profile in port_vlan___campus() else None


def voice_read(profile, args, section):
    from .hport import port_vlan__IOS_VOICE_PROFILES as IOS_VOICE_PROFILES, port_vlan__SWITCHPORT as SWITCHPORT

    return (profile in IOS_VOICE_PROFILES and args.get('interface') is not None
            and 'interfaces' in section.enabled_queries and SWITCHPORT in section.enabled_queries)


def proxy__Proxy__request(kind, targets):
    return kind in ('mac', 'hostname') and any(
        section.catalog_platform() == "cisco_xe" and "c9800_clients" in section.enabled_queries
        for _, _, section, _, _ in targets
    )
