"""FortiADC health checks and static pool bindings."""
from netops_core.api import Rejected

HEALTH = "system health-check"
POOL = "load-balance pool"
BINDING = ("health-check-ctrl", "health-check-list")
FIELDS = ("type", "port", "interval", "method-type", "send-string", "match-type", "status-code")
HTTP_FIELDS = frozenset(("method-type", "send-string", "match-type", "status-code"))
BUILTIN_PREFIX = "lb_hlthck_"


def prechecks(snapshot, table, key, after):
    if table == HEALTH:
        if key.casefold().startswith(BUILTIN_PREFIX):
            return ["the built-in health check is protected"]
        if after is None:
            if pools_using(snapshot, key):
                return ["the health check is still referenced by a pool"]
            return []
        kind = after.get("type")
        if kind not in ("http", "https", "tcp"):
            return ["the health check must use HTTP, HTTPS or TCP"]
        if kind == "tcp" and HTTP_FIELDS & after.keys():
            return ["HTTP parameters require an HTTP or HTTPS health check"]
        if ("status-code" in after and after.get("method-type") == "http_get"
                and after.get("match-type") not in ("match_status", "match_all")):
            return ["an HTTP GET status check requires status matching"]
        return []
    if after is None:
        if snapshot.pool_members(key):
            return ["the pool still contains members"]
        if any(attrs.get("load-balance-pool") == key for attrs in snapshot.virtual_servers().values()):
            return ["the pool is still referenced by a virtual server"]
        return []
    checks = after.get("health-check-list", "").split()
    if after.get("health-check-ctrl") == "enable":
        if len(checks) != 1:
            return ["an enabled pool health check must name one configured check"]
    elif checks:
        return ["enable pool health checking before assigning a check"]
    valid = snapshot.blocks[HEALTH]
    if any(check not in valid for check in checks):
        raise Rejected(["the pool health check does not exist"], reason_codes=["fortiadc_health_check_missing"])
    return []


def pools_using(snapshot, name):
    return {key for key, attrs in snapshot.blocks[POOL].items()
            if name.casefold() in attrs.get("health-check-list", "").casefold().split()}


def runtime_targets(snapshot, plan, select_dynamic, protect):
    table, key = plan["table"], plan["key"]
    if plan["op"] == "create":
        return {}
    pools = {key} if table == POOL else pools_using(snapshot, key)
    if not pools:
        return {}
    members = {f"{pool}:{number}" for pool in pools for number in snapshot.pool_members(pool)}
    real_servers = {entry.attributes["real-server"] for pool in pools
                    for entry in snapshot.pool_members(pool).values() if "real-server" in entry.attributes}
    protect("health-check pool", key, pools | members | real_servers)
    targets = {}
    for name, attrs in snapshot.virtual_servers().items():
        pool = attrs.get("load-balance-pool")
        possible = select_dynamic(name, attrs)
        if possible is not None and pools & possible:
            raise Rejected(["a virtual server selects an affected pool dynamically"],
                           reason_codes=["fortiadc_dynamic_pool"])
        if pool in pools:
            protect("virtual server", name, [name, pool])
            if attrs.get("status", "enable") == "enable":
                targets[name] = pool
    return targets


def check_audit_references(audited, plan):
    if plan["table"] != HEALTH or plan["op"] == "create":
        return
    stack = [audited.tree]
    while stack:
        node = stack.pop()
        if node.path[:1] != (POOL,) or len(node.path) != 2:
            for field, attr in node.attrs.items():
                if field.startswith("health-check") and plan["key"] in attr.values:
                    raise Rejected(["a health-check reference is outside the static pool profile"],
                                   reason_codes=["fortiadc_health_check_reference_unverified"])
        stack.extend(node.sub.values())
        stack.extend(node.entries.values())
