"""Which operations Admin has for a system and its network manager, and which of them have live evidence.

Every operation module names what its code can do in SUPPORTED: {(system, main version, network manager): {table:
operations}}. The exact version goes before "*"; an empty mapping refuses explicitly. An operation of a service carries
the service after @ (create@timesyncd). Live evidence is bound to the exact version and is in identity.tested_builds.
"""

from __future__ import annotations

from netops_core import tested

from . import linux_accounts, linux_firewall, linux_network, linux_networkmanager, netplan, ntp, syslog
from .common import NTP, refuse

MODULES = (netplan, linux_network, linux_networkmanager, ntp, syslog, linux_accounts, linux_firewall)
NETWORK = linux_network.TABLES


def _tables(module, system, manager) -> dict:
    rows = module.SUPPORTED
    return rows.get((system.name, system.major, manager), rows.get((system.name, "*", manager), {}))


def _operation(op, variant):
    return op if variant is None else "%s@%s" % (op, variant)


def supported(system, manager, table) -> frozenset:
    return frozenset(op for module in MODULES for op in _tables(module, system, manager).get(table, ()))


def any_supported(system, manager, tables=None) -> bool:
    """Whether Admin has an operation of one of the tables (default: of any table) for the host."""
    found = {table for module in MODULES for table, ops in _tables(module, system, manager).items() if ops}
    return bool(found if tables is None else found & set(tables))


def require(system, manager, table, op, variant=None, *, undo=False):
    """Refuse an operation of the profile that Admin does not have for the host; a return needs only the table."""
    operations = supported(system, manager, table)
    if not (operations if undo else _operation(op, variant) in operations):
        raise refuse("linux_family_unsupported", "Admin has no %s %s on %s with %s" % (
            table, _operation(op, variant), system.name, manager or "an undetermined network manager"))


def firmware_support(system, manager, table, op, variant=None) -> dict:
    """The live evidence of exactly this system version, network manager, table and operation (with its service)."""
    function = "admin_profile:%s:%s" % (table, _operation(op, variant))
    found = tested.identity_support("linux", system.build, manager, function)
    return found if found is not None else {
        "status": tested.UNTESTED, "platform": "linux", "device_version": system.build, "model": manager,
        "tested_versions": [], "message": None}


def operations(host, profiles, variant) -> dict:
    """The operations of the profiles ({table: profile}) on the host by what a request of each would meet: tested
    passes the gate, untested needs the accepted version, unsupported is refused always. variant is the running time
    service (None when it cannot be told)."""
    groups = {"tested": [], "untested": [], "unsupported": []}
    for table, profile in sorted(profiles.items()):
        service = variant if table == NTP else None
        for op in profile.ops:
            if _operation(op, service) not in supported(host.system, host.manager, table):
                group = "unsupported"
            else:
                group = firmware_support(host.system, host.manager, table, op, service)["status"]
            groups[group].append("%s:%s" % (table, _operation(op, service)))
    return groups


def table_support(host, table, profile, variant) -> dict:
    """The support of a whole table: tested only when every supported operation of the profile has live evidence. A
    table without a supported operation is unknown: an accepted version opens only what is untested."""
    service = variant if table == NTP else None
    available = [op for op in profile.ops if _operation(op, service) in supported(host.system, host.manager, table)]
    if not available:
        return {"status": tested.UNKNOWN, "platform": "linux", "device_version": host.system.build,
                "model": host.manager, "tested_versions": [], "message": None}
    rows = [firmware_support(host.system, host.manager, table, op, service) for op in available]
    return next((row for row in rows if not tested.is_tested(row)), rows[0])


def measured_operations(platform, firmware, supports, listed, tested_identities) -> dict:
    """The Linux operations with live evidence on this host, named as in the operations of the doctor. The support of
    a table is tested only when all its operations are, but a preview decides by the evidence of its own operation.
    An operation of a service (create@timesyncd) is named only when listed, the operations of the doctor, has it: that
    service runs on the host."""
    if platform != "linux":
        return {}

    present = {name for names in (listed or {}).values() for name in names}
    found = {}
    for row in tested_identities():
        table, _, operation = (row.function or "").removeprefix("admin_profile:").partition(":")
        support = supports.get(table)
        if (row.os, row.build) == (platform, firmware) and support and support["status"] != tested.UNKNOWN \
                and row.model == support["model"]:
            name = "%s:%s" % (table, operation)
            if "@" in operation and name not in present:
                continue
            found[name] = tested.identity_support(platform, firmware, row.model, row.function)
    return found


def table_unavailable(platform, support) -> bool:
    """With a known build, unknown support means no operation or no identifiable time service.
    An accepted build cannot make that table available to preview.
    """
    return platform == "linux" and support["status"] == tested.UNKNOWN
