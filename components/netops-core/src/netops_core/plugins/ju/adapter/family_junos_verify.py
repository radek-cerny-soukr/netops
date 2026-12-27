"""Junos steps of the plan verification."""

from __future__ import annotations

import hashlib

from netops_core.domain import Role
from netops_core.host import current_host


def verify_batch(plan, snapshot_raw, expect) -> dict | None:
    """The result of a batch plan, which records the digest of the whole configuration; None for any other plan."""
    from ..plan import junos

    if "batch_snapshots" not in plan:
        return None
    snapshot = junos.load(current_host(Role.ADMIN).engine.decode_snapshot(snapshot_raw), plan["firmware"])
    matches = junos.batch_snapshot_digest(snapshot) == plan["batch_snapshots"][expect]
    return {"result": "match" if matches else "mismatch", "object_matches": matches, "rest_matches": matches,
            "expect": expect, "key": plan["key"], "plan_sha256": plan["plan_sha256"],
            "snapshot_sha256": hashlib.sha256(snapshot_raw).hexdigest(),
            "differences": [] if matches else ["configuration differs from the planned Junos batch state"]}


def differences(plan, profile, snapshot, expect) -> list:
    """The differences of the aggregate device count, the RSTP hierarchy and the order of SRX NAT rules."""
    from ..plan import junos, junos_g140

    found = []
    if "junos_lag_capacity" in plan and junos_g140.capacity(snapshot) != plan["junos_lag_capacity"][expect]:
        found.append("Junos aggregate device-count differs from the planned value")
    if "junos_rstp_root" in plan and junos_g140.rstp_root(snapshot) != plan["junos_rstp_root"][expect]:
        found.append("Junos RSTP hierarchy differs from the planned state")
    if plan["platform"] == "junos" and profile.table in junos.srx.NAT and not junos.srx.nat_order_matches(
            snapshot, plan, expect):
        found.append("the SRX NAT rule is outside its planned evaluation order")
    return found
