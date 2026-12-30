"""Bind the shared policy checks to the role's catalogue and the audit plugins."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cache

from . import policy as shared_policy
from .policy import _require
from .. import registry
from ..api import Family
from ..platforms import ADMIN_PROFILES, AUDITOR_RULES, MANIFEST
from ..port_protection import valid_protected_port, vlan_identifier

PORT_PROTECTION_FIELDS = {"protected_ports", "management_vlans"}


def _ft():
    return registry.layer(Family.FORTINET, "audit.policy_fields")


def _xt():
    return registry.layer(Family.EXTREME, "audit.policy_fields")


def _ru():
    return registry.layer(Family.RUCKUS, "audit.policy_fields")


def _linux():
    return registry.layer(Family.LINUX, "audit.audit_policy_linux")


@dataclass(frozen=True)
class PolicyFacts:
    """What the policy checks need from the rule engines, supplied by the role from its registry."""

    platforms: frozenset          # platforms with an audit (the Auditor catalog keys; the policy names the public ID)
    rules: Mapping                # platform -> the management rule names a policy may require
    certificate_field: str        # FortiADC: the policy field of the certificate expiry warning
    max_certificate_days: int
    fortiswitch_serial: re.Pattern | None   # None: the role reads no FortiSwitch
    ruckus_version: re.Pattern = field(default_factory=lambda: _ru().RUCKUS_VERSION)


@cache
def _profiles(*families):
    return frozenset(profile for profile, os in ADMIN_PROFILES.items()
                     if Family[MANIFEST[os].vendor.upper()] in families)


def _port_protection_platforms():
    return (_profiles(Family.ARISTA, Family.JUNIPER)
            | registry.layer(Family.CISCO, "identity.ksys").PORT_PROTECTION_PLATFORMS)


def _policy_fields():
    return {**_ft().POLICY_FIELDS, **_xt().policy_fields(PORT_PROTECTION_FIELDS), **_ru().POLICY_FIELDS,
            **dict.fromkeys(_port_protection_platforms(), PORT_PROTECTION_FIELDS)}


class _PolicyFields(Mapping):
    """A single profile lookup need not load the complete policy catalogue."""

    def __getitem__(self, platform):
        if platform in _profiles(Family.EXTREME):
            return _xt().policy_fields(PORT_PROTECTION_FIELDS)[platform]
        if platform in _profiles(Family.FORTINET):
            return _ft().POLICY_FIELDS[platform]
        if platform in _profiles(Family.RUCKUS):
            return _ru().POLICY_FIELDS[platform]
        if platform in _port_protection_platforms():
            return PORT_PROTECTION_FIELDS
        raise KeyError(platform)

    def __iter__(self):
        return iter(_policy_fields())

    def __len__(self):
        return len(_policy_fields())


POLICY_FIELDS = _PolicyFields()


def __getattr__(name):
    if name == "PORT_PROTECTION_PLATFORMS":
        return _port_protection_platforms()
    provider = dict(EXOS_RULES=_xt, FORTISWITCH_INTENT=_ft, RUCKUS_VERSION=_ru).get(name)
    if provider is not None:
        return getattr(provider(), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def policy_fields(facts: PolicyFacts) -> dict:
    """The policy document fields per platform, in catalogue order."""
    return {**_policy_fields(), **_ft().certificate_fields(facts.certificate_field)}


def _intent_scopes():
    """Platform sets, allowed keys and errors in the order of the first refusal."""
    yield from _xt().INTENT_SCOPES
    yield _profiles(Family.LINUX), _linux().LINUX_INTENT, "Linux audit_intent fields require Linux"
    yield from _ft().INTENT_SCOPES


def _platform_intent(intent, platform, serial):
    for platforms, fields, message in _intent_scopes():
        _require(platform in platforms or not fields & intent.keys(), message)
    _linux()._validate_linux(intent)
    _ft().validate_intent(intent, serial)
    _xt().validate_intent(intent)


class PolicyAdapter:
    def __init__(self, platform, facts: PolicyFacts):
        self.platform = platform
        self.facts = facts
        # The roles list their Auditor catalogue keys; the policy names the public Auditor ID (one table).
        self.audit_supported = AUDITOR_RULES.get(platform, platform) in facts.platforms
        fields = POLICY_FIELDS.get(platform)
        if platform in _profiles(Family.FORTINET):
            fields = _ft().certificate_fields(facts.certificate_field).get(platform, fields)
        self.policy_fields = frozenset(fields) if fields is not None else None
        self.rules = frozenset(facts.rules[platform]) if platform in facts.rules else None
        self.protected_port_error = "invalid protected port list"
        if platform == "fortios":
            self.protected_port_error += "; FortiOS protected_ports requires a nonempty list of unique FortiSwitch SERIAL:portN keys"

    @property
    def intent_fields(self):
        return frozenset().union(*(fields for _, fields, _ in _intent_scopes()))

    def validate_policy(self, data):
        facts = self.facts
        _ru().validate_policy(data, self.platform, facts.ruckus_version)
        if facts.certificate_field in data:
            days = data[facts.certificate_field]
            _require(type(days) is int and 0 <= days <= facts.max_certificate_days,
                     "certificate_expiry_warning_days must be an integer from 0 to %d" % facts.max_certificate_days)

    def valid_protected_port(self, port):
        return valid_protected_port(self.platform, port)

    def valid_policy_port(self, port):
        return _xt().valid_policy_port(port)

    def management_vlan(self, value):
        name = _xt().management_vlan(self.platform, value)
        if name is not None:
            return name
        numeric = shared_policy.numeric_management_vlan(value)
        if numeric is not None:
            return numeric
        _require(self.platform in _profiles(Family.JUNIPER)
                 and registry.layer(Family.JUNIPER, "identity.ksys").management_vlan_name(value),
                 "invalid management VLAN name")
        return vlan_identifier(value)

    def validate_intent(self, intent):
        _platform_intent(intent, self.platform, self.facts.fortiswitch_serial)

    def validate_account_lockout(self):
        _xt().validate_account_lockout(self.platform)

    def validate_port(self, name, settings):
        _xt().validate_port(self.platform, name, settings)


def validate_policy(data, platform, facts: PolicyFacts):
    return shared_policy.validate_policy(data, PolicyAdapter(platform, facts))


def validate_intent(intent, platform, facts: PolicyFacts):
    return shared_policy.validate_intent(intent, PolicyAdapter(platform, facts))


def load_policy(path, platform, facts: PolicyFacts):
    return shared_policy.load_policy(path, PolicyAdapter(platform, facts))


def load_audit_policy(path, platform, facts: PolicyFacts):
    return shared_policy.load_audit_policy(path, PolicyAdapter(platform, facts))
