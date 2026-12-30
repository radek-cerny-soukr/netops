from __future__ import annotations

from .fortios_rules import declarations
from .fortios_audit import ADMIN, SAFEGUARDS, effective_tree, live_admin_gap
from netops_core.domain_schema import VISIBLE
from netops_core.rules import UNSUPPORTED

check, _checks = declarations()

_BUILTIN_OBJECTS = frozenset(("all", "none", "any", "always"))

_BUILTIN_SERVICES = frozenset(
    (
        "ALL",
        "ALL_TCP",
        "ALL_UDP",
        "ALL_ICMP",
        "ALL_ICMP6",
        "HTTP",
        "HTTPS",
        "DNS",
        "PING",
        "SSH",
        "NTP",
        "DHCP",
        "IKE",
        "SMTP",
        "SMTPS",
        "POP3",
        "IMAP",
        "FTP",
        "TFTP",
        "SNMP",
        "SYSLOG",
        "TRACEROUTE",
        "WINS",
        "LDAP",
        "RADIUS",
        "SAMBA",
        "NFS",
        "RDP",
        "MS-SQL",
        "MYSQL",
    )
)

_VDOM_SECTION = "vdom"
_GLOBAL_SCOPE = "global"
_POLICY_SECTION = "firewall policy"
_INTERFACE_SECTION = "system interface"
_SYSLOG_SECTION = "log syslogd setting"
_NTP_SECTION = "system ntp"

_ADDRESS_SOURCES = (
    ("firewall address",),
    ("firewall addrgrp",),
    ("firewall vip",),
    ("firewall vipgrp",),
)

_SERVICE_SOURCES = (("firewall service custom",), ("firewall service group",))

_SCHEDULE_SOURCES = (
    ("firewall schedule recurring",),
    ("firewall schedule onetime",),
    ("firewall schedule group",),
)

_INTERFACE_SOURCES = (
    (_INTERFACE_SECTION,),
    ("system zone",),
    ("system sdwan", "zone"),
)

_REFERENCES = (
    ("srcaddr", _ADDRESS_SOURCES, _BUILTIN_OBJECTS),
    ("dstaddr", _ADDRESS_SOURCES, _BUILTIN_OBJECTS),
    ("service", _SERVICE_SOURCES, _BUILTIN_OBJECTS | _BUILTIN_SERVICES),
    ("schedule", _SCHEDULE_SOURCES, _BUILTIN_OBJECTS),
    ("srcintf", _INTERFACE_SOURCES, _BUILTIN_OBJECTS),
    ("dstintf", _INTERFACE_SOURCES, _BUILTIN_OBJECTS),
)

_ADMIN_SERVICES = ("http", "https", "ssh", "telnet")

_PRIMARY_IPV4 = "primary-ipv4"
_SECONDARY_IPV4 = "secondary-ipv4"
_IPV6 = "ipv6"


def _vdom_scope(tree):
    for name in (_VDOM_SECTION, _GLOBAL_SCOPE):
        section = tree.section(name)
        if section is not None:
            return name, section
    return None, None


def _node(tree, path):
    node = tree
    for name in path:
        if node is None:
            return None
        node = node.section(name)
    return node


def _entries(tree, *path):
    node = _node(tree, path)
    return {} if node is None else node.entries


def _defined(tree, sources):
    names = set()
    for source in sources:
        names.update(_entries(tree, *source))
    return names


def _object_key(node):
    return "/".join(node.path)


@check("vdom_unsupported")
def vdom_unsupported(tree):
    name, section = _vdom_scope(tree)
    if section is None:
        return
    yield {
        "object_key": name,
        "section": name,
        "line": section.line,
        "evidence": {"vdoms": len(section.entries) if name == _VDOM_SECTION else 0},
    }


@check("dangling_reference")
def dangling_reference(tree):
    defined = {}
    for attribute, sections, _builtins in _REFERENCES:
        defined[attribute] = _defined(tree, sections)
    for policy in _entries(tree, _POLICY_SECTION).values():
        reported = set()
        for attribute, _sections, builtins in _REFERENCES:
            line = policy.line_of(attribute)
            for value in policy.values(attribute):
                if value in builtins or value in defined[attribute]:
                    continue
                object_key = "%s/%s/%s" % (_object_key(policy), attribute, value)
                if object_key in reported:
                    continue
                reported.add(object_key)
                yield {
                    "object_key": object_key,
                    "section": _POLICY_SECTION,
                    "line": line,
                    "evidence": {
                        "policy": policy.path[-1],
                        "attribute": attribute,
                        "value": value,
                    },
                }


def _access_lists(interface):
    yield interface, "allowaccess", _PRIMARY_IPV4
    for address in _entries(interface, "secondaryip").values():
        yield address, "allowaccess", _SECONDARY_IPV4
    ipv6 = interface.section("ipv6")
    if ipv6 is not None:
        yield ipv6, "ip6-allowaccess", _IPV6


def _exposed_access(tree, services, wan_only):
    for interface in _entries(tree, _INTERFACE_SECTION).values():
        if wan_only and interface.value("role") != "wan":
            continue
        for node, attribute, origin in _access_lists(interface):
            allowed = set(node.values(attribute))
            exposed = tuple(service for service in services if service in allowed)
            if not exposed:
                continue
            yield {
                "object_key": _object_key(node),
                "section": _INTERFACE_SECTION,
                "line": node.line_of(attribute),
                "evidence": {
                    "interface": interface.path[-1],
                    "services": " ".join(exposed),
                    "origin": origin,
                },
            }


@check("admin_access_on_untrusted_interface")
def admin_access_on_untrusted_interface(tree):
    yield from _exposed_access(tree, _ADMIN_SERVICES, True)


@check("utm_without_ssl_profile")
def utm_without_ssl_profile(tree):
    for policy in _entries(tree, _POLICY_SECTION).values():
        if policy.value("utm-status") != "enable":
            continue
        if policy.value("ssl-ssh-profile"):
            continue
        yield {
            "object_key": _object_key(policy),
            "section": _POLICY_SECTION,
            "line": policy.line_of("utm-status"),
            "evidence": {
                "policy": policy.path[-1],
                "name": policy.value("name", ""),
            },
        }


@check("no_syslog_target")
def no_syslog_target(tree):
    section = tree.section(_SYSLOG_SECTION)
    if section is None:
        yield {
            "object_key": _SYSLOG_SECTION,
            "section": _SYSLOG_SECTION,
            "line": 0,
            "evidence": {"reason": "section missing"},
        }
        return
    if section.value("status") != "enable":
        yield {
            "object_key": _SYSLOG_SECTION,
            "section": _SYSLOG_SECTION,
            "line": section.line_of("status") or section.line,
            "evidence": {"reason": "status not enable"},
        }
        return
    if not section.value("server"):
        yield {
            "object_key": _SYSLOG_SECTION,
            "section": _SYSLOG_SECTION,
            "line": section.line_of("server") or section.line,
            "evidence": {"reason": "server not set"},
        }


@check("no_ntp_sync")
def no_ntp_sync(tree):
    section = tree.section(_NTP_SECTION)
    if section is None:
        yield {
            "object_key": _NTP_SECTION,
            "section": _NTP_SECTION,
            "line": 0,
            "evidence": {"reason": "section missing"},
        }
        return
    if section.value("ntpsync") != "enable":
        yield {
            "object_key": _NTP_SECTION,
            "section": _NTP_SECTION,
            "line": section.line_of("ntpsync") or section.line,
            "evidence": {"reason": "ntpsync not enable"},
        }
        return
    if section.value("type") != "custom":
        return
    servers = section.section("ntpserver")
    if servers is not None:
        for entry in servers.entries.values():
            if entry.value("server"):
                return
    yield {
        "object_key": _NTP_SECTION,
        "section": _NTP_SECTION,
        "line": section.line if servers is None else servers.line,
        "evidence": {"reason": "no ntp server"},
    }

_GLOBAL_SECTION = "system global"
_AUTO_INSTALL_SECTION = "system auto-install"
_ADMIN_SECTION = "system admin"
_SNMP_COMMUNITY_SECTION = "system snmp community"
_LDAP_SECTION = "user ldap"
_AUTO_INSTALL_ATTRIBUTES = ("auto-install-config", "auto-install-image")
_PLAINTEXT_ADMIN_SERVICES = ("http", "telnet")
_LEGACY_TLS = ("tlsv1-0", "tlsv1-1")
_DEFAULT_ADMIN = "admin"
_SUPER_ADMIN_PROFILE = "super_admin"
_ADMIN_VISIBILITY_UNPROVEN = "admin-visibility-unproven"
_MAX_IDLE_MINUTES = 5
_MAX_LOCKOUT_THRESHOLD = 3
_NOT_NUMERIC = "value-not-numeric"


def _global_hit(section, attribute, evidence):
    return {
        "object_key": _GLOBAL_SECTION,
        "section": _GLOBAL_SECTION,
        "line": section.line_of(attribute) or section.line,
        "evidence": evidence,
    }


def _global_number(section, attribute):
    value = section.value(attribute)
    if value is None or not _numeric(value):
        return None
    return int(value)


def _global_number_status(attribute):
    def status(tree, policy=None):
        from netops_core.rules import EVALUATED, NOT_EVALUATED

        section = tree.section(_GLOBAL_SECTION)
        value = None if section is None else section.value(attribute)
        if value is None or _numeric(value):
            return EVALUATED, ""
        return NOT_EVALUATED, _NOT_NUMERIC
    return status


@check("usb_auto_install")
def usb_auto_install(tree):
    section = tree.section(_AUTO_INSTALL_SECTION)
    if section is None:
        return
    enabled = tuple(name for name in _AUTO_INSTALL_ATTRIBUTES if section.value(name) == "enable")
    if not enabled:
        return
    yield {
        "object_key": _AUTO_INSTALL_SECTION,
        "section": _AUTO_INSTALL_SECTION,
        "line": section.line_of(enabled[0]),
        "evidence": {"enabled": " ".join(enabled)},
    }


@check("static_key_ciphers")
def static_key_ciphers(tree):
    section = tree.section(_GLOBAL_SECTION)
    if section is None:
        return
    value = section.value("ssl-static-key-ciphers")
    if value == "disable":
        return
    yield _global_hit(section, "ssl-static-key-ciphers", {"setting": value or "unset"})


@check("strong_crypto_disabled")
def strong_crypto_disabled(tree):
    section = tree.section(_GLOBAL_SECTION)
    if section is None or section.value("strong-crypto") != "disable":
        return
    yield _global_hit(section, "strong-crypto", {"setting": "disable"})


@check("admin_gui_legacy_tls")
def admin_gui_legacy_tls(tree):
    section = tree.section(_GLOBAL_SECTION)
    if section is None:
        return
    legacy = tuple(version for version in section.values("admin-https-ssl-versions") if version in _LEGACY_TLS)
    if not legacy:
        return
    yield _global_hit(section, "admin-https-ssl-versions", {"versions": " ".join(legacy)})


@check("admin_idle_timeout", status=_global_number_status("admintimeout"))
def admin_idle_timeout(tree):
    section = tree.section(_GLOBAL_SECTION)
    if section is None:
        return
    minutes = _global_number(section, "admintimeout")
    if minutes is None or minutes <= _MAX_IDLE_MINUTES:
        return
    yield _global_hit(section, "admintimeout", {"minutes": minutes})


@check("admin_lockout_threshold", status=_global_number_status("admin-lockout-threshold"))
def admin_lockout_threshold(tree):
    section = tree.section(_GLOBAL_SECTION)
    if section is None:
        return
    attempts = _global_number(section, "admin-lockout-threshold")
    if attempts is None or attempts <= _MAX_LOCKOUT_THRESHOLD:
        return
    yield _global_hit(section, "admin-lockout-threshold", {"attempts": attempts})


def admin_visibility_status(tree, policy=None):
    from netops_core.rules import EVALUATED, NOT_EVALUATED

    if tree.section(_ADMIN_SECTION) is None:
        return EVALUATED, ""
    for account in _entries(tree, _ADMIN_SECTION).values():
        if account.value("accprofile") == _SUPER_ADMIN_PROFILE:
            return EVALUATED, ""
    return NOT_EVALUATED, _ADMIN_VISIBILITY_UNPROVEN


def _default_admin_status(tree, context):
    from netops_core.rules import NOT_EVALUATED, section_missing

    if tree.section(ADMIN) is None:
        return NOT_EVALUATED, section_missing(ADMIN)
    reason = live_admin_gap(tree, context)
    if reason:
        return NOT_EVALUATED, reason
    return admin_visibility_status(tree)


@check("default_admin_account", status=_default_admin_status, audit_context=True,
       offline_scope=lambda tree: True)
def default_admin_account(tree, context=None):
    account = _entries(tree, _ADMIN_SECTION).get(_DEFAULT_ADMIN)
    if account is None:
        return
    yield {
        "object_key": _object_key(account),
        "section": _ADMIN_SECTION,
        "line": account.line,
        "evidence": {"account": _DEFAULT_ADMIN},
    }


@check("plaintext_admin_access")
def plaintext_admin_access(tree):
    yield from _exposed_access(tree, _PLAINTEXT_ADMIN_SERVICES, False)


@check("snmp_community")
def snmp_community(tree):
    for community in _entries(tree, _SNMP_COMMUNITY_SECTION).values():
        if community.value("status") == "disable":
            continue
        yield {
            "object_key": _object_key(community),
            "section": _SNMP_COMMUNITY_SECTION,
            "line": community.line,
            "evidence": {"community": community.path[-1]},
        }


@check("policy_service_all")
def policy_service_all(tree):
    for policy in _entries(tree, _POLICY_SECTION).values():
        if policy.value("action") != "accept" or "ALL" not in policy.values("service"):
            continue
        yield {
            "object_key": _object_key(policy),
            "section": _POLICY_SECTION,
            "line": policy.line_of("service"),
            "evidence": {
                "policy": policy.path[-1],
                "name": policy.value("name", ""),
            },
        }


@check("policy_logging_disabled")
def policy_logging_disabled(tree):
    for policy in _entries(tree, _POLICY_SECTION).values():
        if policy.value("logtraffic") != "disable":
            continue
        yield {
            "object_key": _object_key(policy),
            "section": _POLICY_SECTION,
            "line": policy.line_of("logtraffic"),
            "evidence": {
                "policy": policy.path[-1],
                "name": policy.value("name", ""),
            },
        }


@check("ldap_without_tls")
def ldap_without_tls(tree):
    for server in _entries(tree, _LDAP_SECTION).values():
        setting = server.value("secure")
        if setting in ("ldaps", "starttls"):
            continue
        yield {
            "object_key": _object_key(server),
            "section": _LDAP_SECTION,
            "line": server.line_of("secure") or server.line,
            "evidence": {"server": server.path[-1], "setting": setting or "unset"},
        }


_SAFEGUARD_PREFIX = "netops-sg-"
def _safeguard_status(tree, context):
    from netops_core.rules import EVALUATED, NOT_EVALUATED

    if context.live and context.snapshot is not None:
        for section in SAFEGUARDS:
            visibility = context.visibility(section)
            if visibility.state != VISIBLE:
                return NOT_EVALUATED, visibility.reason
    return EVALUATED, ""


@check("netops_safeguard_leftover", status=_safeguard_status, audit_context=True, partial=True)
def netops_safeguard_leftover(tree, context=None):
    if context is not None:
        tree = effective_tree(tree, context)
    for section in SAFEGUARDS:
        for name, entry in sorted(_entries(tree, section).items()):
            if not name.startswith(_SAFEGUARD_PREFIX):
                continue
            yield {
                "object_key": _object_key(entry),
                "section": section,
                "line": entry.line,
                "evidence": {"object": section.split(" ", 1)[1], "name": name},
            }


from . import checks_cis, checks_fortios_taxonomy, management

from .management import management_fortios_address_unused
from .management import management_fortios_address_policy
from .management import management_fortios_group_empty
from .management import management_fortios_group_dangling
from .management import management_fortios_group_cycle
from .management import management_fortios_dhcp_conflict
from .management import management_fortios_dhcp_subnet
from .checks_cis import _numeric, password_policy
from .checks_cis import single_cpu_high
from .checks_cis import gui_display_hostname
from .checks_cis import admin_no_trusthost
from .checks_cis import event_disabled
from .checks_cis import faz_unencrypted
from .checks_cis import ssl_legacy_tls
from .checks_cis import av_detection_disabled
from .checks_cis import policy_wan_missing_profile
from .checks_cis import dnsfilter_log_all_domain
from .checks_cis import appctrl_default_port
from .checks_fortios_taxonomy import (
    external_login, ntp_auth, snmp_v3_auth_priv, ssh_v1, syslog_level, unused_up,
)


# The FortiOS catalog rule whose finding makes the audit incomplete (a multi-VDOM export; Auditor 1.0.23
# state.SCOPE_MARKER). The host passes it with the catalog: Catalog(path, legacy=True, scope_markers=SCOPE_MARKERS).
MARKER_STATES = {management.SCOPE_REASON: (UNSUPPORTED, management.SCOPE_REASON)}
SCOPE_MARKERS = tuple(MARKER_STATES)


def checks():
    """Return all FortiOS checks in catalog registration order."""
    return _checks() + management.checks() + checks_cis.checks() + checks_fortios_taxonomy.checks()


ADMIN_PLATFORMS = ("fortios", "fortiadc")


def admin_parsers(parser):
    """Both platforms use the same level-one syntax."""
    return tuple((platform, parser) for platform in ADMIN_PLATFORMS)


def uses_shared_tree(platform) -> bool:
    """Only FortiOS shares the running operation's parsed configuration with the audit."""
    return platform == "fortios"
