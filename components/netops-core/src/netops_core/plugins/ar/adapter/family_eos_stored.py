"""The Arista EOS fields and operations of a stored plan, asked by engine_read in its order."""

from __future__ import annotations

import re

# the fields that only a plan of the family may hold
OPTIONAL_FIELDS: frozenset[str]
SAVE_PLATFORMS = ("eos",)
POE_CYCLE_TABLES: tuple[str, ...]


def __getattr__(name: str):
    if name == "OPTIONAL_FIELDS":
        from ..plan import eos_snmp_user

        globals()[name] = frozenset(("acl_attachment_links", eos_snmp_user.VAULT))
    elif name == "POE_CYCLE_TABLES":
        from ..plan import eos

        globals()[name] = (eos.POE_TABLE,)
    else:
        raise AttributeError(name)
    return globals()[name]


def discovers_neighbors(plan) -> bool:
    return plan["platform"] == "eos" and "oneshot" in plan


def check_operations(plan) -> None:
    from ..plan import eos_snmp_user
    from . import eos_maintenance

    if plan["table"] == eos_maintenance.BOOT_TABLE:
        eos_maintenance.validate_boot_plan(plan)
    if plan["table"] == eos_maintenance.RESTORE_TABLE:
        eos_maintenance.validate_restore_plan(plan)
    if (plan["platform"], plan["table"]) == ("eos", eos_snmp_user.TABLE) or eos_snmp_user.VAULT in plan:
        eos_snmp_user.validate_plan(plan)


def invalid_startup_save(plan) -> bool:
    from . import eos_save

    return plan["op"] == "save" and plan["platform"] == "eos" and not eos_save.valid_plan(plan)


def state_schemas() -> dict:
    from ..plan import eos

    return {("eos", "interface"): eos.INTERFACE_STATE_SCHEMA}


def accepts_cycle_state(plan) -> bool:
    from ..plan import eos

    return plan["platform"] == "eos" and plan["table"] in (eos.BOUNCE_TABLE, eos.POE_TABLE)


def valid_acl_attachment(plan) -> bool:
    from ..plan import eos

    links = plan["acl_attachment_links"]
    return not (plan["platform"] != "eos" or plan["table"] not in eos.eos_acl.TABLES
                or not isinstance(links, dict)
                or any(type(link) is not bool or not isinstance(slot, str)
                       or not re.fullmatch(r"(?:Ethernet[0-9/]+|Vlan[0-9]+):(?:in|out)", slot)
                       for slot, link in links.items()))
