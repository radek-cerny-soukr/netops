"""Stage a static virtual server and verify each active pool cutover."""
from netops_admin.errors import Rejected

VS = "load-balance virtual-server"
ROLLOUT = VS + "/rollout"
FIELDS = ("type", "interface", "ip", "port", "load-balance-profile", "load-balance-method",
          "load-balance-pool", "status")


def prechecks(snapshot, op, key, after):
    before = snapshot.virtual_servers().get(key)
    if after is None:
        return ([] if before and before.get("status", "enable") == "disable"
                else ["disable the virtual server before removing it"])
    pool = after.get("load-balance-pool")
    if pool not in snapshot.pools or not snapshot.pool_members(pool):
        return ["the requested pool must exist and contain members before virtual server configuration"]
    if op == "create":
        if after.get("status") != "disable":
            return ["create the virtual server disabled, then enable it separately"]
        if after.get("interface") not in snapshot.blocks["system interface"]:
            return ["the requested virtual server interface does not exist"]
        for attrs in snapshot.virtual_servers().values():
            if (attrs.get("ip"), attrs.get("port", "80")) == (after.get("ip"), after.get("port", "80")):
                return ["the IPv4 address and port are already configured for a virtual server"]
    return []


def require_impact(plan):
    if plan.get("endpoint_impact") != plan["key"]:
        raise Rejected(["this FortiADC operation requires endpoint_impact naming the object"],
                       reason_codes=["endpoint_impact_required"])
