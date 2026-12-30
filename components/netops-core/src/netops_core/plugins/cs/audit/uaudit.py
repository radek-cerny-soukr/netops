"""Cisco Auditor declarations. Collection and check modules load only on demand."""
from __future__ import annotations

from functools import cache, partial
from pathlib import Path
from types import SimpleNamespace

from netops_core import formats, registry, rules
from netops_core.api import Family
from netops_core.disclosure_channels import FACTS
from netops_core.rules import CheckError

PARSER = formats
EVIDENCE_CLASSES: dict[str, dict[str, str]] = {
    "cisco-ios": dict.fromkeys(
        ("count", "expected", "level", "protocol", "seconds", "state", "storage_type", "version", "vlan"), FACTS),
    "cisco-nxos": dict.fromkeys(
        ("count", "expected", "level", "minutes", "port", "privacy", "protocols", "state", "vlan"), FACTS),
}


COLLECTION_NAMES = ("RUNNING", "SNMP_USERS", "ios_full_privilege")
_DEFAULT = object()


def collection_defaults():
    """Load the optional command objects only for a collection request."""
    family = registry.layer(Family.CISCO, "audit.family_cisco")
    return tuple(getattr(family, key) for key in COLLECTION_NAMES)


def collection_default(name):
    """Resolve only the legacy collection attributes exposed by the role."""
    if name not in COLLECTION_NAMES:
        raise AttributeError(name)
    return collection_defaults()[COLLECTION_NAMES.index(name)]


def SSH_STEPS(family, *, RUNNING, SNMP_USERS):
    # The collection module also exports the default steps as a mapping.
    steps = getattr(family, "ssh_steps", family.SSH_STEPS)
    return steps(RUNNING=RUNNING, SNMP_USERS=SNMP_USERS)


def FAMILY(*, RUNNING=_DEFAULT, SNMP_USERS=_DEFAULT, ios_full_privilege=_DEFAULT):
    """Bind the role's command objects and privilege test for one collector."""
    family = registry.layer(Family.CISCO, "audit.family_cisco")
    if RUNNING is _DEFAULT:
        RUNNING = family.RUNNING
    if SNMP_USERS is _DEFAULT:
        SNMP_USERS = family.SNMP_USERS
    if ios_full_privilege is _DEFAULT:
        ios_full_privilege = family.ios_full_privilege
    return SimpleNamespace(
        __name__=family.__name__,
        SSH_STEPS=SSH_STEPS(family, RUNNING=RUNNING, SNMP_USERS=SNMP_USERS),
        frame=family.frame, known_end=family.known_end, auxiliary=family.auxiliary,
        session_full=family.session_full, verified=family.verified,
        visibility=partial(family.visibility, ios_full_privilege=ios_full_privilege),
    )


CATALOG_DIR = Path(__file__).parent / "catalog"
_ADAPTED = {}


def declarations():
    """Keep decorator arguments local until the caller supplies the rule registrar."""
    pending = []

    def check(name, **options):
        def record(function):
            pending.append((name, options, function))
            return function
        return record

    def register(check):
        for name, options, function in pending:
            check(name, **options)(function)

    return check, register


def check(name, contextual=False, status=None, **options):
    """Register a check declared by a Cisco platform module."""
    def register(function):
        if catalog_checks.cache_info().currsize:
            raise CheckError("rule engine already assembled, cannot register check %s" % name)
        if name in _ADAPTED:
            raise CheckError("duplicate check %s" % name)
        _ADAPTED[name] = rules.Check(name, function, contextual, status, **options)
        return function

    return register


def _check_module(family, name):
    """Leave a missing check module, or the collection module it uses, to catalog validation.

    Propagate any other missing dependency."""
    try:
        return registry.layer(family, name)
    except ModuleNotFoundError as error:
        if error.name not in (__package__ + "." + name.removeprefix("audit."), __package__ + ".family_cisco"):
            raise
        return None


@cache
def catalog_checks() -> tuple[dict[str, rules.Catalog], tuple[rules.Check, ...]]:
    """Declare paths without reading either catalog. Each load validates only the requested key."""
    modules = {
        "cisco-ios": _check_module(Family.CISCO, "audit.checks_cisco_ios"),
        "cisco-nxos": _check_module(Family.CISCO, "audit.checks_cisco_nxos"),
    }
    catalogs = {}
    for name, module in modules.items():
        if hasattr(module, "register"):
            module.register(check)
        catalogs[name] = rules.Catalog(CATALOG_DIR / f"{name}.json")
    return catalogs, tuple(_ADAPTED.values())
