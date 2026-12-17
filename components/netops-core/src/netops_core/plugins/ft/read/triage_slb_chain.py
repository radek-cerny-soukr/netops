"""The read chain of the FortiADC virtual-server triage in the Fortinet plugin.

Moved from the Helper engine. The Helper performs the device reads and passes them in as `config_step`, `query_step`
and `miss`; this module decides which objects to read, in which order and what each step is required for. It performs
no device I/O and holds no state.
"""
from __future__ import annotations

from typing import Any, Callable

from ..disclosure.config_fortiadc import SAFE_FORTIADC_OBJECT
from . import triage_slb as rules


def adc_step_permitted(inventory: dict[str, Any], allow_icmp: bool, arguments: dict[str, Any]) -> bool:
    """Whether a suggested next step is inside the target inventory (`allow_icmp`: the egress policy allows ICMP)."""
    if arguments["recipe"] not in inventory.get("diagnostic_recipes", ()):
        return False
    if arguments.get("address") not in inventory.get("addresses", ()):
        return False
    if "health_check" in arguments and arguments["health_check"] not in inventory.get("adc_health_checks", ()):
        return False
    return arguments["recipe"] != "ping" or allow_icmp


def pool_references(entries: list[dict[str, Any]], vs_source: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The candidate pools of content-routing or schedule entries, by pool name in the order of their entries: each
    with the entries that name it and their sources (the virtual server config first)."""
    references: dict[str, dict[str, Any]] = {}
    for item in entries:
        if item["pool"] is not None:
            reference = references.setdefault(item["pool"], {"name": item["pool"], "relation": "configured_candidate",
                                                             "entries": [], "sources": [vs_source]})
            reference["entries"].append(item["entry"])
            reference["sources"].append(item["sources"][1])
    return references


def read_chain(virtual_server: str, vdom: str, inventory: dict[str, Any], config_step: Callable[..., Any],
               query_step: Callable[..., Any], miss: Callable[..., None], sources: dict[str, dict[str, Any]]
               ) -> tuple[dict[str, Any], Any]:
    """Read the object chain of one virtual server; returns the chain and the steps the verdict requires.

    `sources` is filled by the steps (the caller owns it); `chain` carries the parsed configuration and runtime.
    """
    chain: dict[str, Any] = {"virtual_server": virtual_server, "vdom": vdom}
    vs = config_step("vs_config", "load-balance virtual-server " + virtual_server,
                     lambda text: rules.virtual_server_config(text, virtual_server))
    chain["vs"] = {"config": vs, "runtime": None}
    pool_name = vs["pool"] if vs else None
    chain["pool"] = {"name": pool_name, "config": None}
    required = rules.REQUIRED_STEPS
    content_routing = bool(vs) and vs["content_routing"] == "enable"
    if content_routing:
        # the pool is chosen per request by the content-routing entries; read each entry (at most
        # MAX_CONTENT_ROUTES) and name its pool as a configured candidate. With exactly one candidate pool and every
        # entry read, that pool is the pool of every routed request and is evaluated like a static pool.
        chain["pool"]["selection"] = "content_routing"
        chain["content_routing"] = []
        required = ["vs_config", "slb_vs_stat", "system_performance"]
        complete = bool(vs["content_routing_list"])
        if not complete:
            miss("content_routing", "empty", "content-routing enable without content-routing-list")
        for index, entry in enumerate(dict.fromkeys(vs["content_routing_list"])):
            safe = SAFE_FORTIADC_OBJECT.fullmatch(entry) is not None
            step = "content_routing:" + entry if safe else "content_routing"
            if index >= rules.MAX_CONTENT_ROUTES or not safe:
                complete = False
                miss(step, "truncated" if index >= rules.MAX_CONTENT_ROUTES else "unparsed")
                continue
            value = config_step(step, "load-balance content-routing " + entry,
                                lambda text, n=entry: rules.content_routing_config(text, n))
            required.append(step)
            if value is None:
                complete = False
            elif value["schedule_list"] == "enable":
                complete = False
                miss(step, "unsupported", "content-routing entry selects its pool by schedule-list")
            chain["content_routing"].append({
                "entry": entry, "type": value["type"] if value else None,
                "pool": value["pool"] if value and value["schedule_list"] != "enable" else None,
                "conditions": value["conditions"] if value else None,
                "sources": [sources["vs_config"], *([sources[step]] if value else [])]})
        references = pool_references(chain["content_routing"], sources["vs_config"])
        chain["pool"]["references"] = list(references.values())
        chain["pool"]["candidates_complete"] = complete
        single = list(references) if complete and len(references) == 1 else []
        pool_name = single[0] if single else None
        chain["pool"]["name"] = pool_name
        if pool_name is not None and SAFE_FORTIADC_OBJECT.fullmatch(pool_name):
            required.append("pool_config")
            chain["pool"]["config"] = config_step("pool_config", "load-balance pool " + pool_name,
                                                  lambda text: rules.pool_config(text, pool_name))
        required = tuple(required)
    elif vs and vs["schedule_list"] == "enable":
        # The pool is chosen by schedule: read the schedule-pool entries and their schedule groups; the
        # candidate pools are configured references only, the device output names no active pool.
        chain["pool"]["selection"] = "schedule"
        chain["schedule"], chain["schedule_groups"] = [], []
        required = ["vs_config", "slb_vs_stat", "system_performance"]
        complete = bool(vs["schedule_pool_list"])
        if not complete:
            miss("schedule_pool", "empty", "schedule-list enable without schedule-pool-list")
        for index, entry in enumerate(dict.fromkeys(vs["schedule_pool_list"])):
            safe = SAFE_FORTIADC_OBJECT.fullmatch(entry) is not None
            step = "schedule_pool:" + entry if safe else "schedule_pool"
            complete = False if index >= rules.MAX_SCHEDULE_ENTRIES or not safe else complete
            if index >= rules.MAX_SCHEDULE_ENTRIES:
                miss(step, "truncated")
                continue
            if not safe:
                miss(step, "unparsed")
                continue
            value = config_step(step, "load-balance schedule-pool " + entry,
                                lambda text, n=entry: rules.schedule_pool_config(text, n))
            complete = complete and value is not None
            required.append(step)
            chain["schedule"].append({"entry": entry, "schedule": value["schedule"] if value else None,
                                      "pool": value["pool"] if value else None,
                                      "sources": [sources["vs_config"], *([sources[step]] if value else [])]})
        for name in dict.fromkeys(item["schedule"] for item in chain["schedule"] if item["schedule"]):
            if not SAFE_FORTIADC_OBJECT.fullmatch(name):
                miss("schedule_group", "unparsed")
                continue
            step = "schedule_group:" + name
            value = config_step(step, "system schedule-group " + name,
                                lambda text, n=name: rules.schedule_group_config(text, n))
            required.append(step)
            chain["schedule_groups"].append({"name": name, "members": value["members"] if value else None,
                                             "sources": [sources[step]] if value else []})
        references = pool_references(chain["schedule"], sources["vs_config"])
        chain["pool"]["references"] = list(references.values())
        chain["pool"]["candidates_complete"] = complete
        required = tuple(required)
    elif vs and (pool_name is None or not SAFE_FORTIADC_OBJECT.fullmatch(pool_name)):
        miss("pool_config", "unparsed" if pool_name else "not_applicable")
    elif vs:
        chain["pool"]["config"] = config_step("pool_config", "load-balance pool " + pool_name,
                                              lambda text: rules.pool_config(text, pool_name))
    else:
        miss("pool_config", "not_applicable")
    pool = chain["pool"]["config"]
    checks: list[str] = []
    if pool:
        for name in [*pool["health_check"], *(c for m in pool["members"] for c in (m["health_check"] or ()))]:
            if name not in checks:
                checks.append(name)
    chain["health_checks"] = []
    for index, name in enumerate(checks):
        step = "health_check_config:" + name
        if index >= rules.MAX_HEALTH_CHECKS:
            miss(step, "truncated")
            continue
        if not SAFE_FORTIADC_OBJECT.fullmatch(name) or name not in inventory.get("adc_health_checks", ()):
            miss(step, "unsupported", "health check is not enrolled in adc_health_checks")
            continue
        value = config_step(step, "system health-check " + name, lambda text, n=name: rules.health_check_config(text, n))
        chain["health_checks"].append({"name": name, "config": value})
    tls_profile = vs["client_ssl_profile"] if vs else None
    waf_profile = vs["waf_profile"] if vs else None
    dos_profile = vs["dos_profile"] if vs else None
    chain["tls"] = {"config": None, "runtime": None}
    chain["waf"] = {"config": None, "runtime": None}
    chain["dos"] = {"config": {"profile": dos_profile} if dos_profile else None, "runtime": None}
    if tls_profile:
        if SAFE_FORTIADC_OBJECT.fullmatch(tls_profile):
            chain["tls"]["config"] = config_step("tls_config", "load-balance client-ssl-profile " + tls_profile,
                                                 lambda text: {"profile": tls_profile}, defaults=False)
        else:
            miss("tls_config", "unparsed")
    if waf_profile:
        if SAFE_FORTIADC_OBJECT.fullmatch(waf_profile):
            chain["waf"]["config"] = config_step("waf_config", "security waf profile " + waf_profile,
                                                 lambda text: {"profile": waf_profile})
        else:
            miss("waf_config", "unparsed")
    runtime = query_step("slb_vs_stat", "slb_vs_stat", {"vdom": vdom, "virtual_server": virtual_server},
                         lambda text: rules.parse_vs_stat(text, virtual_server, vdom))
    chain["vs"]["runtime"] = runtime
    if runtime and chain["pool"].get("selection") == "schedule":
        # What vs_stat prints, with its source; on 7.6.7 build 0676 not the pool the schedule selects.
        chain["pool"]["references"] += [{"name": item["name"], "relation": "reported_by_vs_stat",
                                         "sources": [sources["slb_vs_stat"]]} for item in runtime["pools"]]
    chain["load"] = query_step("slb_load", "slb_load", None, lambda text: rules.parse_slb_load(text, virtual_server))
    chain["members"] = []
    if pool:
        # Joined by pool name and member id; a candidate missing from vs_stat keeps an unknown (None) runtime.
        states = rules.pool_runtime_members((runtime or {}).get("pools"), pool_name) or {}
        for member in pool["members"]:
            state = states.get(member["id"])
            chain["members"].append({
                "id": member["id"], "real_server": member["real_server"], "config_status": member["status"],
                "runtime": {"hc_state": state["hc_state"], "last_state_change": state["last_state_change"]}
                if state else None})
    if tls_profile:
        chain["tls"]["runtime"] = query_step("tls_handshake_stats", "tls_handshake_stats",
                                             {"virtual_server": virtual_server}, rules.parse_tls_stats)
    if dos_profile:
        chain["dos"]["runtime"] = {}
        for query in ("dos_access_limit", "dos_conn_limit", "dos_req_limit"):
            value = query_step(query, query, {"virtual_server": virtual_server},
                               lambda text: rules.parse_dos(text, virtual_server))
            if value is not None:
                chain["dos"]["runtime"][query] = value
    if waf_profile:
        chain["waf"]["runtime"] = query_step("waf_signature_status", "waf_signature_status", None,
                                             rules.parse_key_values)
    chain["resources"] = {"runtime": query_step("system_performance", "system_performance", None,
                                                rules.parse_key_values)}
    # Resolve only DOWN members, once per real server, within the reserved read plan (not with content routing,
    # whose entry reads use that part of the plan).
    chain["real_servers"] = {}
    if pool and runtime and not content_routing:
        states = {m["id"]: m for p in runtime["pools"] if p["name"] == pool_name for m in p["members"]}
        names = list(dict.fromkeys(m["real_server"] for m in pool["members"]
                                  if m["status"] == "enable" and m["real_server"]
                                  and states.get(m["id"], {}).get("hc_state") not in (None, "UP")))
        for index, name in enumerate(names):
            step = "real_server_config:" + name
            if index >= rules.MAX_REAL_SERVERS:
                miss(step, "truncated")
                continue
            if not SAFE_FORTIADC_OBJECT.fullmatch(name):
                miss(step, "unparsed")
                continue
            address = config_step(step, "load-balance real-server " + name,
                                  lambda text, n=name: rules.real_server_address(text, n))
            if address is not None:
                chain["real_servers"][name] = address
    return chain, required
