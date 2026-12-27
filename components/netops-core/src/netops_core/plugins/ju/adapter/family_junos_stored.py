"""The Juniper Junos fields and operations of a stored plan, asked by engine_read in its order."""

from __future__ import annotations

import re

from netops_core.api import Rejected, STATE_UNREADABLE

# the fields that only a plan of the family may hold
OPTIONAL_FIELDS: frozenset[str]
POE_CYCLE_TABLES: tuple


def __getattr__(name: str):
    """Resolve plan constants only when the corresponding Junos layer is used."""
    if name == "OPTIONAL_FIELDS":
        global OPTIONAL_FIELDS
        from ..plan import junos_aaa
        from . import junos_maintenance

        OPTIONAL_FIELDS = frozenset((
            "link_before", "junos_lag_capacity", "junos_rstp_root", "batch_snapshots", junos_aaa.STATE,
            junos_aaa.AUTHORIZATION, junos_maintenance.WINDOW, "junos_empty_bgp_group",
        ))
        return OPTIONAL_FIELDS
    if name == "POE_CYCLE_TABLES":
        global POE_CYCLE_TABLES
        from ..plan import junos

        POE_CYCLE_TABLES = (junos.POE_CYCLE_TABLE,)
        return POE_CYCLE_TABLES
    raise AttributeError(name)


def binds_host_key(plan) -> bool:
    from . import junos_maintenance

    return (plan["platform"], plan["table"]) == ("junos", junos_maintenance.TABLE)


def discovers_neighbors(plan) -> bool:
    return plan["platform"] == "junos" and "oneshot" in plan


def check_batch_snapshots(plan) -> None:
    atomic_batch = plan["platform"] == "junos" and "batch_steps" in plan
    if atomic_batch or "batch_snapshots" in plan:
        digests = plan.get("batch_snapshots")
        if (not atomic_batch or not isinstance(digests, dict) or set(digests) != {"before", "after"}
                or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
                       for value in digests.values()) or digests["before"] == digests["after"]):
            raise Rejected(["plan holds invalid Junos batch snapshots"], reason_codes=[STATE_UNREADABLE])


def check_operations(plan) -> None:
    """The AAA state and authorization, the reboot and the cluster failover."""
    from ..plan import junos, junos_aaa
    from . import junos_maintenance

    predicted = plan["predicted"]
    if "junos_empty_bgp_group" in plan and (
            plan["junos_empty_bgp_group"] is not True or plan["platform"] != "junos"
            or plan["table"] != junos.routing.GROUP or plan["op"] not in ("create", "delete")):
        raise Rejected(["plan holds an invalid Junos BGP group check"], reason_codes=[STATE_UNREADABLE])
    if junos_aaa.STATE in plan:
        state = plan[junos_aaa.STATE]
        if (plan["platform"] != "junos" or plan["table"] not in junos_aaa.TARGETS
                or not isinstance(state, dict) or set(state) - {"tag", "sealed", "committed_tag"}
                or not re.fullmatch(r"[a-f0-9]{64}", str(state.get("tag", "")))
                or ("sealed" in state and (plan["op"] != "delete"
                    or not re.fullmatch(r"(?:[a-f0-9]{2}){29,512}", str(state["sealed"]))))
                or ("committed_tag" in state and (plan["op"] != "create"
                    or not re.fullmatch(r"[a-f0-9]{64}", str(state["committed_tag"]))))):
            raise Rejected(["plan holds invalid Junos AAA state"], reason_codes=[STATE_UNREADABLE])
    if junos_aaa.AUTHORIZATION in plan:
        authorizations = plan[junos_aaa.AUTHORIZATION]
        if (plan["platform"] != "junos" or plan["table"] not in junos_aaa.TABLES
                or not isinstance(authorizations, dict) or set(authorizations) != {"write", "check"}
                or not all(junos_aaa.valid_authorization(value) for value in authorizations.values())):
            raise Rejected(["plan holds invalid Junos AAA authorization"], reason_codes=[STATE_UNREADABLE])
    if plan["op"] == "reboot" or plan["table"] == junos_maintenance.TABLE or junos_maintenance.WINDOW in plan:
        after, before = predicted["after"], predicted["before"]
        window = plan.get(junos_maintenance.WINDOW, junos_maintenance.RETURN_SECONDS)
        if (plan["platform"] != "junos" or plan["op"] != "reboot"
                or plan["table"] != plan["key"] or plan["key"] != junos_maintenance.TABLE
                or plan.get("endpoint_impact") != plan["key"] or plan["inverse"]
                or plan["safeguard_id"] is not None or not isinstance(before, dict) or not isinstance(after, dict)
                or set(after) != {"hostname", "model", "version"} or set(before) != {*after, "boot_time"}
                or any(not isinstance(value, str) or before[name] != value for name, value in after.items())
                or type(before["boot_time"]) is not int or before["boot_time"] <= 0
                or plan["commands"] != [junos_maintenance.COMMAND] or type(window) is not int
                or not junos_maintenance.MIN_RETURN_SECONDS <= window <= junos_maintenance.MAX_RETURN_SECONDS):
            raise Rejected(["plan holds an invalid Junos reboot operation"], reason_codes=[STATE_UNREADABLE])
    if plan["op"] == "failover":
        if (plan["platform"] != "junos" or plan["table"] != junos.srx.FAILOVER
                or plan.get("endpoint_impact") != plan["key"] or plan["inverse"]
                or plan["safeguard_id"] is not None or any(side is None for side in predicted.values())):
            raise Rejected(["plan holds an invalid Junos failover operation"], reason_codes=[STATE_UNREADABLE])
        primary = predicted["after"].get("primary")
        if primary not in ("node0", "node1"):
            raise Rejected(["plan holds an invalid Junos failover node"], reason_codes=[STATE_UNREADABLE])
        target = junos.srx.failover_target(plan["key"], {"node": int(primary[-1])})
        if plan["commands"] != [target.write] or predicted["after"] != junos.srx.predict_failover(target, predicted["before"]):
            raise Rejected(["plan holds an inconsistent Junos failover operation"], reason_codes=[STATE_UNREADABLE])


def state_schemas() -> dict:
    from ..plan import junos

    return {("junos", "interface"): junos.INTERFACE_STATE_SCHEMA}


def valid_link_before(plan) -> bool:
    predicted = plan["predicted"]
    return not (plan["platform"] != "junos" or plan["table"] != "interface"
                or plan["link_before"] not in ("up", "down")
                or "speed" not in (predicted["before"] or {})
                or "speed" in (predicted["after"] or {}))


def accepts_cycle_state(plan) -> bool:
    from ..plan import junos

    return plan["platform"] == "junos" and plan["table"] in junos.CYCLE_TABLES


def check_layout(plan) -> None:
    """The LAG capacity and the RSTP hierarchy that the plan binds."""
    from ..plan import junos_g140

    junos_lag = plan["platform"] == "junos" and plan["table"] == junos_g140.LAG
    if junos_lag or "junos_lag_capacity" in plan:
        capacity = plan.get("junos_lag_capacity")
        if (not junos_lag or not isinstance(capacity, dict) or set(capacity) != {"before", "after"}
                or any(value is not None and (not isinstance(value, str) or not re.fullmatch(r"[0-9]+", value))
                       for value in capacity.values())):
            raise Rejected(["plan holds invalid Junos LAG capacity"], reason_codes=[STATE_UNREADABLE])
    rstp = plan["platform"] == "junos" and plan["table"] in (junos_g140.RSTP, junos_g140.RSTP_PORT)
    if rstp or "junos_rstp_root" in plan:
        layout = plan.get("junos_rstp_root")
        if (not rstp or not isinstance(layout, dict) or set(layout) != {"before", "after"}
                or any(value not in ("absent", "empty", "configured") for value in layout.values())):
            raise Rejected(["plan holds invalid Junos RSTP configuration hierarchy"], reason_codes=[STATE_UNREADABLE])
