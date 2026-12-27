#!/usr/bin/env python3
"""Compare two saved Helper triage_health results offline, oldest first."""

import argparse
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
import json
import math
import os
from pathlib import Path
import re
import sys


MAX_BYTES = 32 * 1024 * 1024
# firmware_support.platform is the OS discriminator common to all health plans.
PROFILES = {
    "FortiOS": ("fortinet",), "IOS": ("cisco_ios",), "IOS XE": ("cisco_xe",),
    "NX-OS": ("cisco_nxos",), "Switch Engine": ("exos",), "fabric_engine": ("fabric_engine",),
    "Junos": ("juniper_junos", "juniper_junos_els"), "Ruckus Unleashed": ("ruckus_unleashed",),
}
# Query -> location of its evidence. A successful read alone does not prove evaluation.
FORTI = {
    "system_status": "identity", "conserve_state": "chain.resources.conserve",
    "performance": "chain.resources.performance", "session_stats": "chain.sessions",
    "ha_status": "chain.ha.mode", "ha_checksum": "chain.ha.checksum",
    "ntp_status": "chain.ntp", "autoupdate_versions": "chain.updates",
    "physical_interfaces": "chain.links.physical", "sdwan_health": "chain.links.sdwan",
}
JUNOS = {"version": "identity", **{q: "chain." + q for q in (
    "environment", "routing_engine", "system_alarms", "chassis_alarms", "ntp_status")}}
RUCKUS = {"system_info": "chain.resources", "access_points": "chain.access_points",
          "ethernet_info": "chain.ethernet.ports", "mesh_topology": "chain.mesh_topology"}
IOS = {"version": "identity", "cpu": "cpu", "memory": "memory", "environment": "environment",
       "ntp_status": "ntp", "ntp_associations": "ntp.peers"}
HA = {"c9800_redundancy": "ha.redundancy", "c9800_chassis_rmi": "ha.chassis"}
PLANS = {
    "FortiOS": FORTI, "Junos": JUNOS, "Ruckus Unleashed": RUCKUS,
    "IOS": IOS, "IOS XE": {**IOS, "platform_resources": "platform_resources"},
    "NX-OS": {"version": "identity", "system_resources": "system_resources", "environment": "environment",
              "modules": "modules", "processes_cpu": "processes_cpu", "ntp_status": "ntp",
              "ntp_associations": "ntp.peers"},
    "Switch Engine": {"version": "identity", **{q: q for q in (
        "switch", "memory", "cpu_monitoring", "temperature", "fans", "power", "stacking", "mlag_peer", "ntp")}},
    "fabric_engine": {"version": "identity", "software": "identity.build", "port_state": None,
                      **{q: q for q in ("khi_performance_cpu", "khi_performance_memory", "khi_resource_scaling",
                                        "sys_info_power", "sys_info_fan", "temperature", "poe_main",
                                        "port_errors_all", "log_messages")}},
}
REQUIRED_FIELDS = {
    "conserve_state": ("memory_conserve_mode", "used_percent", "red_percent", "extreme_percent",
                       "freeable_percent", "green_percent"),
    "switch": ("state",), "cpu_monitoring": ("five_minutes_percent",),
    "system_resources": ("memory_status",), "poe_main": ("applicable",),
}
# Row identity (never printed) and fields needed to evaluate that row.
ROWS = {
    "fans": (("name",), ("state",)), "power": (("name",), ("state",)),
    "sys_info_fan": (("tray", "unit"), ("status",)), "sys_info_power": (("supply",), ("status",)),
    "temperature": (("sensor",), ("state",)), "modules": (("slot",), ("state", "online_diagnostic_status")),
    "routing_engine": (("slot",), ("memory_used_percent", "cpu_used_percent", "cpu_sample")),
    "physical_interfaces": (("name",), ("status",)), "autoupdate_versions": (("package",), ()),
    "khi_performance_cpu": (("slot",), ("average_5_minutes_percent",)),
    "khi_performance_memory": (("slot",), ("current_percent",)),
    "ntp_associations": (("address",), ("reachable", "selected")),
    "mesh_topology": (("mac",), ("role",)),
    "access_points": (("mac",), ()), "ethernet_info": (("interface",), ("physical_link",)),
}
ABSENT = {"empty", "absent", "not present", "notpresent"}
CONTEXT_ONLY = {
    "FortiOS": {"performance", "session_stats"}, "IOS": {"cpu", "memory"}, "IOS XE": {"cpu", "memory"},
    "NX-OS": {"processes_cpu", "system_resources.cpu_percent"},
    "fabric_engine": {"khi_resource_scaling", "port_errors_all", "log_messages"},
    "Ruckus Unleashed": {"memory", "poe_mode"},
}
RULES = {
    "conserve_state": {"F-CONSERVE-ON", "F-MEM-RED", "F-MEM-EXTREME"},
    "ha_status": {"F-HA-STATUS"}, "ha_checksum": {"F-HA-CHECKSUM"},
    "sdwan_health": {"F-SDWAN-DEAD"}, "autoupdate_versions": {"F-UPDATE-EXPIRED"},
    "ntp_status": {"F-NTP-UNSYNC", "ntp_not_synchronized", "ntp_disabled"},
    "ntp_associations": {"ntp_peer_unreachable", "ntp_not_synchronized"},
    "platform_resources": {"platform_resource_threshold"}, "c9800_redundancy": {"c9800_ha_degraded"},
    "environment": {"environment_fault", "environment_status", "environment_alarm"},
    "modules": {"module_status"}, "system_resources": {"memory_status"},
    "system_alarms": {"active_alarm"}, "chassis_alarms": {"active_alarm"},
    "routing_engine": {"high_cpu_utilization", "high_memory_utilization"},
    "access_points": {"no_master_wired_link"}, "switch": {"switch_not_operational"},
    "stacking": {"stack_node_outside_active_topology"}, "mlag_peer": {"mlag_checkpoint_down"},
    "ntp": {"ntp_disabled"}, "temperature": {"temperature_alarm", "temperature_warning"},
    "poe_main": {"poe_status_abnormal", "poe_power_usage_high"},
    **dict.fromkeys(("fans", "power", "sys_info_power", "sys_info_fan"), {"hardware_alarm"}),
    **dict.fromkeys(("memory", "khi_performance_memory"), {"memory_utilization_high"}),
    **dict.fromkeys(("cpu_monitoring", "khi_performance_cpu"), {"sustained_cpu_utilization_high"}),
}
REASONS = set("""
    truncated timeout unsupported not_applicable unparsed empty incomplete permission_denied device_cli_error
    transport_error not_enabled ntp_synchronization_unreported port_list_unverified vdom_unverified
    vdom_membership_unverified vdom_admin_global_scope_unavailable identity_unverified pair_unverified
    chassis_role_mismatch missing not_evaluated unevaluated partial unknown
""".split())
FIELDS = set("""
    ok target identity firmware_support platform vantage verdict missing coverage findings sources checked
    chain hypotheses next_steps complete started_at finished_at captured_at vdom vdom_mode data_scopes
    unavailable_metrics warnings strict_layer strict_coverage error_code failed_step error tool truncated
    scope data_scope profile vrf current_vdom ntp incomplete
""".split())
INVALID = "unknown or incompatible triage_health format"


class InputError(Exception):
    pass


def require(condition, message=INVALID):
    if not condition:
        raise InputError(message)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def nonfinite(_):
    raise InputError("invalid JSON number")


def load(path):
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        require(len(raw) <= MAX_BYTES, "file exceeds 32 MiB")
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique, parse_constant=nonfinite)
    except OSError:
        raise InputError("cannot read file") from None
    except (ValueError, RecursionError):
        raise InputError("invalid JSON") from None
    require(isinstance(data, dict))
    if "result" in data:
        require(data.get("jsonrpc", "2.0") == "2.0" and "error" not in data
                and not ({"structuredContent", "target", "verdict", "isError"} & data.keys()),
                "ambiguous or failed JSON-RPC response")
        data = data["result"]
        require(isinstance(data, dict) and "structuredContent" in data, "missing MCP structuredContent")
    if "structuredContent" in data:
        require(data.get("isError", False) is False and not ({"target", "verdict", "error"} & data.keys()),
                "ambiguous or failed MCP response")
        data = data["structuredContent"]
    require(isinstance(data, dict) and not ({"structuredContent", "isError", "result"} & data.keys()))
    return data


def stamp(value):
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        raise InputError("invalid capture time") from None
    require(moment.tzinfo is not None, "capture time needs a time zone")
    return moment


def at(data, path):
    for key in path.split("."):
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def partial(record):
    return isinstance(record, dict) and (
        record.get("truncated", False) is not False or record.get("complete", True) is not True
        or record.get("evaluated", True) is not True or record.get("unparsed_lines")
        or record.get("incomplete") or record.get("state") in REASONS or record.get("status") in REASONS
        or record.get("reason") in REASONS)


@dataclass
class Reading:
    # Private matching data must never be copied into the report.
    level: int = 0
    detail: object = None
    limits: tuple = ()
    serial: str = None
    label: str = ""
    link: tuple = ()


@dataclass
class Check:
    gap: str = ""
    faults: Counter = field(default_factory=Counter)
    rows: dict = field(default_factory=dict)
    expected: set = field(default_factory=set)
    affected: Counter = field(default_factory=Counter)
    reported: set = field(default_factory=set)
    limits: tuple = ()
    summary: bool = False

    @contextmanager
    def evidence(self):
        """One malformed row must not discard the rest of the table."""
        try:
            yield
        except (KeyError, AttributeError, IndexError, TypeError, ValueError, OverflowError):
            self.gap = "incomplete"

    def record(self, key, level=0, *, rule=None, **details):
        if key in self.rows:
            self.gap = "ambiguous rows"
        if level and rule:
            self.expected.add(rule)
            if rule not in ("F-HA-CHECKSUM", "module_status"):
                self.affected[rule] += 1
        self.rows[key] = Reading(level, **details)

    def port(self, key, value, speed=None):
        status = str(value).lower().split()
        if not status or status[0] not in ("up", "down", "disabled"):
            self.gap = "incomplete"
            return
        link = ()
        if status[0] == "up":
            text = str(speed if speed is not None else " ".join(status[1:])).strip().lower()
            match = re.fullmatch(r"(\d{1,6}(?:\.\d{1,3})?)\s*([mgt])bps(?:\s+(?:\(duplex:\s*)?(full|half)\)?)?", text)
            if match:
                mbps = Decimal(match[1]) * {"m": 1, "g": 1000, "t": 1000000}[match[2]]
                link = (mbps, match[3])
        self.record(key, int(status[0] != "up"), label=status[0], link=link)

    def state(self):
        counts = self.faults | self.affected
        parts = [f"{rule} x{count}" if count > 1 else rule for rule, count in sorted(counts.items())]
        # Only fixed labels may leave the comparator, even for an unknown state.
        if not parts and any(row.level and not row.label for key, row in self.rows.items()
                             if key not in ("mode", "primary_power_status", "redundant_power_status")):
            parts.append("degraded")
        if self.gap:
            parts.append("gap (" + self.gap + ")")
        return ", ".join(parts) or "checked"


def percent(value):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 100:
        raise ValueError
    return value


def severity(state):
    if state in ("minor", "yellow", "w", "warning", "check", "testing"):
        return 1
    if state in ("critical", "red", "c"):
        return 3
    return 2


def sources_for(data, os_name):
    if os_name == "FortiOS":
        return {}
    raw = data["sources"]
    if os_name in ("Junos", "Ruckus Unleashed"):
        require(isinstance(raw, dict) and all(q == item["query"] for q, item in raw.items()))
        return raw
    require(isinstance(raw, list))
    sources = {item["query"]: item for item in raw}
    require(len(sources) == len(raw), "duplicate source")
    return sources


def capture_time(data, os_name, sources):
    if os_name == "Junos":
        return stamp(sources["version"]["captured_at"])
    if os_name in ("FortiOS", "Ruckus Unleashed"):
        start = stamp(data["started_at"])
        require(start <= stamp(data["finished_at"]), "capture finishes before it starts")
        return start
    return stamp(data["captured_at"])


def scope_of(data, os_name, checked):
    if os_name == "FortiOS":
        require(data.get("vdom_mode") in ("disable", "multiple") and isinstance(data.get("vdom"), str)
                and data["vdom"].strip() and "<UNVERIFIED" not in data["vdom"], "unverified VDOM scope")
        require(data.get("current_vdom", data["vdom"]) == data["vdom"], "conflicting VDOM scope")
        if data["vdom_mode"] == "multiple":
            scopes = data["data_scopes"]
            require(isinstance(scopes, dict) and all(scopes.get(q) in ("device", "vdom") for q in checked),
                    "unverified VDOM data scope")
            require(at(data, "chain.sessions.data_scope") in (None, scopes.get("session_stats")),
                    "conflicting session scope")
        else:
            require(data["vdom"] == "root" and not data.get("data_scopes"), "invalid VDOM scope")
    return {key: data[key] for key in ("scope", "data_scope", "vdom_mode", "vdom", "vrf") if key in data}


class Snapshot:
    def __init__(self, data):
        require(data["ok"] is True and data.get("tool", "triage_health") == "triage_health")
        require(not ({"schema_version", "format_version", "schema"} & data.keys()), "unsupported format version")
        self.target = data["target"]
        require(isinstance(self.target, str) and self.target.strip() and "<UNVERIFIED" not in self.target,
                "missing or unverified target")
        vantage = data.get("vantage", {})
        require(vantage.get("device", self.target) == self.target and vantage.get("kind", "device_cli_read")
                == "device_cli_read", "different target or observation scope")
        self.os = data["firmware_support"]["platform"]
        require(self.os in PLANS, "unknown operating system")
        profiles = PROFILES[self.os]
        self.profile = data.get("platform", profiles[0] if len(profiles) == 1 else None)
        require(self.profile in profiles and data.get("profile", self.profile) == self.profile,
                "conflicting operating system or profile")
        identity = data["identity"]
        version = "version" if self.os in ("FortiOS", "Ruckus Unleashed") else "os_version"
        require(isinstance(identity, dict) and isinstance(identity.get(version), str) and identity[version])
        if self.os == "FortiOS":
            require(identity["product"].startswith(("FortiGate-", "FortiWiFi-")) and identity["build"])
        self.models = (identity.get("product"), identity.get("model"), data["firmware_support"].get("model"))
        self.device = identity.get("serial_number") or identity.get("mac")
        require(self.device is None or isinstance(self.device, str))
        require(data["verdict"] in ("fault_found", "incomplete", "no_fault_in_checked_data"))
        require(isinstance(data["missing"], list) and isinstance(data["findings"], list)
                and isinstance(data["coverage"], dict))
        sources = sources_for(data, self.os)
        self.time = capture_time(data, self.os, sources)
        plan = PLANS[self.os].copy()
        if self.os in ("FortiOS", "Junos", "Ruckus Unleashed"):
            require(isinstance(data["chain"], dict) and isinstance(data["checked"], list))
            checked = set(data["checked"])
            require(len(checked) == len(data["checked"]))
        else:
            require(type(data["complete"]) is bool)
            checked = set(sources)
        steps = {item["step"] for item in data["missing"]}
        if self.os == "Ruckus Unleashed":
            event = "events_activities" if "events_activities" in checked | steps else "events"
            plan[event] = "chain.mesh_disconnect_events"
        if self.os == "IOS XE" and ("ha" in data or (checked | steps) & (HA.keys() | {"ha"})):
            plan.update(HA)
        require((checked | steps) & (plan.keys() - {"version", "system_status", "system_info"}))
        self.scope = scope_of(data, self.os, checked)
        self.scopes = data.get("data_scopes", {})
        require(isinstance(self.scopes, dict))
        self.unknown = len(data.keys() - FIELDS - {p.split(".")[0] for p in plan.values() if p})
        self.unknown += len(vantage.keys() - {"device", "kind", "packets_sent", "sees", "does_not_see"})
        if "chain" in data:
            chain_fields = {p.split(".")[1] for p in plan.values() if p and p.startswith("chain.")}
            self.unknown += len(data["chain"].keys() - chain_fields - {"master", "reported_ap_count"})
        self.unknown += len(identity.keys() - {"product", "version", "build", "model", "hostname", "os_version",
                                               "serial_number", "uptime", "name", "mac", "ip"})
        self.unknown += len(data["firmware_support"].keys() - {
            "platform", "model", "device_version", "status", "tested_versions", "message"})
        for source in sources.values():
            self.unknown += len(source.keys() - {"query", "status", "total_bytes", "content_sha256", "captured_at",
                                                "call", "complete", "truncated", "evaluated", "incomplete"})
            require(source.get("call", "triage_health") == "triage_health")
        self.unknown += len((checked | steps | sources.keys() | data["coverage"].keys()) - plan.keys()
                            - {"ha", "account"})
        self.checks = {}
        self.not_assessed = set(CONTEXT_ONLY.get(self.os, ()))
        self.links = {}
        self.loss = {}
        self.read_checks(data, plan, checked, sources)

    def read_checks(self, data, plan, checked, sources):
        for query, path in plan.items():
            value = at(data, path) if path else True
            source = sources.get(query, {})
            check = self.checks[query] = Check()
            if query not in checked or (self.os != "FortiOS" and not source):
                check.gap = "missing"
            elif self.os in ("Switch Engine", "fabric_engine") and "status" not in source:
                check.gap = "not_evaluated"
            elif source.get("status", "ok") != "ok":
                status = source["status"]
                check.gap = status if status in REASONS else "incomplete"
            elif partial(source) or query in data["coverage"] or partial(value) or (
                    path and "." in path and partial(at(data, path.rsplit(".", 1)[0]))):
                check.gap = "incomplete"
            elif value is None or value == {} or value == "" or (value == [] and query not in {
                    "system_alarms", "chassis_alarms", "mesh_topology", "events", "events_activities",
                    "ntp_associations"}):
                check.gap = "not_evaluated"
            # Coverage and row evidence are independent. Helper retains parsed
            # rows even when another line or a related read is incomplete.
            if value is not None and check.gap != "not_applicable":
                reason = check.gap
                with check.evidence():
                    self.evidence(query, value, data)
                check.gap = reason or check.gap
        for item in data["missing"]:
            self.unknown += len(item.keys() - {"step", "reason", "error", "error_code", "lines", "detail", "mac"})
            query, reason = item["step"], item["reason"]
            if query in ("account", "ha"):
                self.checks.setdefault(query, Check())
            if query in self.checks:
                self.checks[query].gap = reason if reason in REASONS else "incomplete"
            else:
                self.checks["snapshot"] = Check("incomplete")
        self.has_dead_link = "dead" in self.links.values()
        for finding in data["findings"]:
            self.finding(finding)
        if self.os == "Ruckus Unleashed" and any(self.checks[q].gap for q in ("system_info", "ethernet_info")):
            self.checks["access_points"].gap = self.checks["access_points"].gap or "incomplete"
        if "c9800_redundancy" in plan and (at(data, "ha.state") not in ("degraded", "synchronized")
                                         or self.checks["c9800_chassis_rmi"].gap):
            self.checks["c9800_redundancy"].gap = "incomplete"
        if "c9800_redundancy" in plan:
            with self.checks["c9800_redundancy"].evidence():
                self.validate_pair(data)
        for query, check in self.checks.items():
            if not check.gap and check.expected - check.reported:
                check.gap = "missing finding"
            elif not check.gap and query != "access_points" and check.reported - check.expected:
                check.gap = "unconfirmed finding"
            if query in ("memory", "cpu_monitoring", "switch", "poe_main", "conserve_state"):
                check.summary = True
            if check.faults and not check.rows and query not in ("ntp", "ntp_status", "ntp_associations"):
                check.summary = True
        incomplete = data["verdict"] == "incomplete" or data.get("complete", True) is not True
        # NX-OS includes absent sensors in its incomplete verdict. FortiOS excludes
        # inapplicable HA/SD-WAN steps, so they cannot explain a partial result.
        explained = any(c.gap and (c.gap != "not_applicable" or self.os == "NX-OS")
                        for c in self.checks.values())
        self.partial = bool(data.get("truncated") or data.get("incomplete") or partial(data.get("chain"))
                            or partial(data["coverage"])
                            or (incomplete and not explained) or "snapshot" in self.checks)
        if self.partial:
            self.checks["snapshot"] = Check("truncated" if data.get("truncated") else "incomplete")
        if not self.partial and data["verdict"] == "fault_found" and not data["findings"] and not any(
                c.gap and c.gap != "not_applicable" for c in self.checks.values()):
            raise InputError("fault verdict without findings")

    def evidence(self, query, value, data):
        check = self.checks[query]
        # A summary can survive the loss of the very field used by the rule.
        required = REQUIRED_FIELDS.get(query, ())
        if any(value.get(k) is None for k in required):
            check.gap = "incomplete"
            return
        if query == "ha_status" and (at(data, "chain.ha.warnings") is None or not (
                at(data, "chain.ha.health_status") or at(data, "chain.ha.warnings"))):
            check.gap = "incomplete"
        if query == "sdwan_health":
            require(isinstance(value, list))
            for row in value:
                with check.evidence():
                    self.unknown += len(row.keys() - {"health_check", "seq", "member", "state",
                                                      "packet_loss", "latency", "jitter"})
                    name, seq, member = row.get("health_check"), row.get("seq"), row.get("member")
                    key = (name, seq, member)
                    if (not isinstance(name, str) or not name or type(seq) is not int or not 0 <= seq <= 2**31 - 1
                            or (member is not None and not isinstance(member, str)) or "member" not in row
                            or "<UNVERIFIED" in name or "<UNVERIFIED" in (member or "")
                            or row.get("state") not in ("alive", "dead") or partial(row) or key in self.links):
                        check.gap = "incomplete"
                    else:
                        self.links[key] = row["state"]
                        if row["state"] == "dead":
                            check.expected.add("F-SDWAN-DEAD")
                        if row["state"] == "alive" and row.get("packet_loss") is not None:
                            self.loss[key] = percent(row["packet_loss"])
        elif query == "ntp_status":
            if self.os == "FortiOS":
                reachable = Counter()
                for server in value["servers"]:
                    with check.evidence():
                        name = server["server"] or server["address"]
                        if (partial(server) or not name or not server["state"]
                                or "<UNVERIFIED" in str((name, server["state"]))):
                            check.gap = "incomplete"
                            continue
                        reachable[name] += int(server["state"] == "reachable")
                for name, count in reachable.items():
                    check.record(name, int(not count), detail=count, label=f"reachable x{count}")
                if value.get("ntpsync") == "disabled":
                    check.faults["ntp_disabled"] = 1
                elif value.get("ntpsync") != "enabled" or value.get("synchronized") not in ("yes", "no"):
                    check.gap = "incomplete"
                elif value["synchronized"] == "no":
                    check.expected.add("F-NTP-UNSYNC")
                    check.faults["F-NTP-UNSYNC"] = 1
            elif self.os == "NX-OS":
                if not value.get("distribution_state"):
                    check.gap = "incomplete"
            elif type(value.get("synchronized")) is not bool:
                check.gap = "not_evaluated"
            elif not value["synchronized"]:
                rule = "ntp_disabled" if value.get("enabled") is False else "ntp_not_synchronized"
                check.expected.add(rule)
                check.faults[rule] = 1
        elif query == "ntp":
            if value.get("enabled") is False:
                check.expected.add("ntp_disabled")
                check.faults["ntp_disabled"] = 1
            elif value.get("synchronized") is None:
                check.gap = "ntp_synchronization_unreported"
        elif query == "ntp_associations":
            if self.os == "NX-OS":
                if type(data["ntp"].get("synchronized")) is not bool:
                    check.gap = "incomplete"
                elif not data["ntp"]["synchronized"]:
                    check.expected.add("ntp_not_synchronized")
            elif data["ntp"].get("associations_complete") is not True:
                check.gap = "incomplete"
            if data["ntp"].get("synchronized") and not any(
                    isinstance(r, dict) and r.get("selected") and r.get("reachable") for r in value):
                check.gap = "incomplete"
        elif query == "poe_main" and value.get("applicable") is False:
            check.gap = "not_applicable"
        elif query == "poe_main" and any(value.get(k) is None for k in (
                "status", "available_watts", "consumption_watts", "usage_threshold_percent")):
            check.gap = "incomplete"
        elif query == "poe_main":
            check.limits = (value["usage_threshold_percent"], value["available_watts"])
            if value["status"] != "NORMAL":
                check.expected.add("poe_status_abnormal")
            if value["available_watts"] and 100 * value["consumption_watts"] >= (
                    percent(value["usage_threshold_percent"]) * value["available_watts"]):
                check.expected.add("poe_power_usage_high")
            for key in ("primary_power_status", "redundant_power_status"):
                if key in value:
                    check.record(key, int(value[key] != "Present and operational"), detail=value[key])
        elif query == "memory" and self.os == "Switch Engine":
            if percent(value["used_percent"]) >= 90:
                check.expected.add("memory_utilization_high")
        elif query == "cpu_monitoring" and percent(value["five_minutes_percent"]) >= 90:
            check.expected.add("sustained_cpu_utilization_high")
        elif query == "switch" and value["state"] != "OPERATIONAL":
            check.expected.add("switch_not_operational")
        elif query == "system_resources":
            state = value["memory_status"].lower()
            check.record("memory", 0 if state == "ok" else severity(state), rule="memory_status", detail=state)
        elif query == "conserve_state":
            check.limits = tuple(percent(value[k]) for k in ("red_percent", "extreme_percent", "green_percent"))
            if value["memory_conserve_mode"] == "on":
                check.expected.add("F-CONSERVE-ON")
            elif value["memory_conserve_mode"] != "off":
                check.gap = "incomplete"
            used = percent(value["used_percent"])
            if used >= check.limits[0]:
                check.expected.add("F-MEM-RED")
            if used + percent(value["freeable_percent"]) >= check.limits[1]:
                check.expected.add("F-MEM-EXTREME")

        if query in ROWS:
            keys, measured = ROWS[query]
            if query == "ntp_associations" and self.os == "NX-OS":
                keys = ("remote", "vrf")
            if query == "temperature" and self.os == "fabric_engine":
                measured = ("temperature_c",)
            self.inventory(query, value, keys, measured)
        elif query == "platform_resources":
            self.inventory(query, value["resources"], ("resource",), ("state", "warning", "critical"))
        elif query == "environment":
            if self.os == "Junos":
                self.inventory(query, value, ("item",), ("status",))
            else:
                groups = ({"fan": "fan", "power": "supply", "temperature": "sensor"} if self.os == "NX-OS"
                          else {"fans": "name", "temperatures": "name", "power_supplies": "slot"})
                for group, key in groups.items():
                    keys = ("module", key) if group == "temperature" else (key,)
                    self.inventory(query, value.get(group), keys, ("state",), group)
        elif query == "stacking":
            topology = value.get("active_topology")
            if value.get("enabled") and not topology:
                check.gap = "incomplete"
            ring = topology == "Ring"
            check.record("ring", int(not ring), label="ring" if ring else "non-ring")
            self.inventory(query, value.get("nodes", []), ("mac",), ("state", "flags"))
        elif query == "mlag_peer":
            self.inventory(query, value["peers"], ("name",), ("checkpoint_status",))
        elif query in ("chassis_alarms", "system_alarms"):
            self.inventory(query, value, ("description",), ("class",))
        elif query in ("events", "events_activities"):
            events = Counter()
            for row in value:
                with check.evidence():
                    events[row["time"], row["ap"], row["root_ap"]] += 1
            for key, count in events.items():
                check.record(key, count, label="mesh disconnect")
        elif query == "system_info":
            redundancy = at(data, "chain.master.smart_redundancy")
            if redundancy:
                enabled = redundancy["enabled"] == "Enabled"
                if enabled and {redundancy["local_status"], redundancy["peer_status"]} != {"Active", "Standby"}:
                    check.gap = "incomplete"
                check.record("redundancy", int(not enabled), label="enabled" if enabled else "disabled")
        elif query == "ha_status":
            ha = at(data, "chain.ha")
            standalone = value.lower() == "standalone"
            check.record("mode", int(standalone), label="standalone" if standalone else "cluster")
            for warning, count in Counter(ha["warnings"]).items():
                check.record(("warning", warning), count, rule="F-HA-STATUS")
            if ha["health_status"] not in (None, "OK"):
                check.record("status", 1, rule="F-HA-STATUS", detail=ha["health_status"])
                check.summary = not ha["warnings"]
        elif query == "ha_checksum":
            members = value["members"]
            if len(members) < 2:
                check.gap = "incomplete"
            for scope in ("global", "all"):
                # Only equality within one capture matters. A normal configuration
                # change can alter every digest while all members still agree.
                groups = {}
                for name, row in members.items():
                    with check.evidence():
                        if not row[scope] or "<UNVERIFIED" in row[scope]:
                            check.gap = "incomplete"
                            continue
                        groups.setdefault(row[scope], set()).add(name)
                known = sum(map(len, groups.values()))
                for group in groups.values():
                    peers = frozenset(group)
                    for name in peers:
                        check.record((scope, name), known - len(peers), rule="F-HA-CHECKSUM", detail=peers)
        elif query in HA:
            self.controller(query, value, data)

    def validate_pair(self, data):
        check = self.checks["c9800_redundancy"]
        chassis = self.checks["c9800_chassis_rmi"]
        if check.gap or chassis.gap:
            return
        processors = at(data, "ha.redundancy.processors")
        members = at(data, "ha.chassis")
        roles = {row["role"]: row["slot"] for row in processors}
        if (len(members) != 2 or len(processors) != 2 or set(roles) != {"active", "standby"}
                or any(roles.get(row["role"].lower()) != row["slot"]
                       or row.get("local") != (row["role"].lower() == "active") for row in members)):
            check.gap = "pair_unverified"
        # The controller finding covers both reads. Keep chassis faults in the
        # combined comparison even when an unrelated processor recovers.
        for key, row in chassis.rows.items():
            check.record(("chassis", key), row.level, detail=row.detail)
        degraded = any(row.level for row in check.rows.values())
        if degraded or at(data, "ha.state") == "degraded":
            check.expected.add("c9800_ha_degraded")
        if degraded != (at(data, "ha.state") == "degraded"):
            check.gap = "inconsistent HA state"

    def controller(self, query, value, data):
        check = self.checks[query]
        if query == "c9800_chassis_rmi":
            for row in value:
                with check.evidence():
                    check.record((row["slot"], row["mac"]), int(row["state"] != "Ready"), detail=row["state"])
            return
        for field in ("configured_mode", "operating_mode", "communications", "hardware_mode"):
            normal = {"communications": "up", "hardware_mode": "duplex"}.get(field, "sso")
            with check.evidence():
                check.record(field, int(value[field].lower() != normal), detail=value[field])
        for row in value["processors"]:
            with check.evidence():
                state = {"active": "ACTIVE", "standby": "STANDBY HOT"}[row["role"]]
                slot = row["slot"]
                check.record(("processor", slot), int(row["state"] != state), detail=row["state"])
                version = re.sub(r"(?<=\.)0(?=\d)", "", row["version"])
                os_version = re.sub(r"(?<=\.)0(?=\d)", "", data["identity"]["os_version"])
                check.record(("version", slot), int(version != os_version), detail=version)

    def inventory(self, query, rows, keys, measured, group=""):
        check = self.checks[query]
        if not isinstance(rows, list) or (not rows and query not in {
                "ntp_associations", "stacking", "mlag_peer", "mesh_topology", "system_alarms", "chassis_alarms"}):
            check.gap = "incomplete"
            return
        # IOS XE omits the switch number on temperature sensors. Junos
        # reissues alarms with new timestamps. Match each group worst first.
        grouped = group == "temperatures" or query in ("chassis_alarms", "system_alarms")
        groups = {}
        for row in rows:
            with check.evidence():
                if partial(row):
                    check.gap = "incomplete"
                if (query == "temperature" and self.os == "fabric_engine"
                        and row == {"sensor": None, "temperature_c": 0, "warning_c": None,
                                    "critical_c": None, "rows": []}):
                    self.not_assessed.add(query)
                    continue
                if (any(k not in row or (row[k] in (None, "") and k != "vrf"
                                         and query != "routing_engine") for k in keys)
                        or any(row.get(k) in (None, "") for k in measured)
                        or any("<UNVERIFIED" in str(row.get(k)) for k in keys + measured)):
                    check.gap = "incomplete"
                    continue
                key = (group, *(row[k] for k in keys))
                state = str(row.get("state", row.get("status", ""))).casefold()
                if state in ABSENT and query in ("fans", "power", "environment"):
                    continue
                if self.os == "NX-OS" and query == "environment" and state == "none":
                    continue
                if grouped:
                    if group == "temperatures":
                        key += (row.get("location"),)
                    else:
                        state = row["class"].lower()
                    level = 0 if state in ("green", "ok", "good", "normal") else severity(state)
                    groups.setdefault(key, []).append((level, state))
                else:
                    self.row(query, key, row, state)
        for key, states in groups.items():
            rule = "environment_alarm" if group == "temperatures" else "active_alarm"
            for rank, (level, state) in enumerate(sorted(states, reverse=True)):
                check.record((*key, rank), level, rule=rule, detail=state)

    def row(self, query, key, row, state):
        check = self.checks[query]
        if query in ("fans", "power", "sys_info_fan", "sys_info_power"):
            if "<UNVERIFIED" in str(row.get("serial")):
                check.gap = "unit identity"
            normal = {"fans": "operational", "power": "powered on", "sys_info_fan": "ok", "sys_info_power": "up"}
            check.record(key, 0 if state == normal[query] else severity(state), rule="hardware_alarm",
                         detail=state, serial=row.get("serial"))
        elif query == "temperature" and self.os == "fabric_engine":
            low, high = row.get("warning_c"), row.get("critical_c")
            if low is None and high is None:
                check.gap = "not_evaluated"
            level = (2 if high is not None and row["temperature_c"] >= high else
                     1 if low is not None and row["temperature_c"] >= low else 0)
            check.record(key, level, limits=(low, high), rule="temperature_alarm" if level == 2 else "temperature_warning")
        elif query == "temperature":
            check.record(key, 0 if state == "normal" else severity(state), rule="temperature_alarm", detail=state)
        elif query == "environment":
            if self.os == "Junos":
                rule = "environment_fault" if state in ("failed", "check", "abnormal", "alarm") else None
                normal = ("ok", "online", "present")
            elif self.os == "NX-OS":
                rule, normal = "environment_status", ("ok",)
            else:
                rule, normal = "environment_alarm", ("green", "ok", "good", "normal")
            limits = (row["minor_celsius"], row["major_celsius"]) if key[0] == "temperature" else ()
            if limits and state in normal and row["current_celsius"] >= min(limits):
                check.gap = "inconsistent temperature"
            check.record(key, 0 if state in normal else severity(state), rule=rule, detail=state, limits=limits)
        elif query == "modules":
            normal = state in ("ok", "active", "standby", "ha-standby")
            check.record(key, 0 if normal else severity(state), rule="module_status", detail=state)
            check.record(("diagnostic", key), int(row["online_diagnostic_status"].lower() != "pass"),
                         rule="module_status")
        elif query == "platform_resources":
            # IOS XE can include both an absolute value and a parenthesized percentage.
            usage = re.search(r"(\d{1,3}(?:\.\d+)?)%\)?$", row["usage"])
            warning = re.fullmatch(r"(\d+(?:\.\d+)?)%", row["warning"])
            if state == "h" and usage and warning and float(usage[1]) >= float(warning[1]):
                check.gap = "inconsistent utilization"
            check.record(key, {"h": 0, "w": 1, "c": 2}[state], rule="platform_resource_threshold",
                         limits=(row["warning"], row["critical"]))
        elif query == "ntp_associations":
            if type(row["reachable"]) is not bool or type(row["selected"]) is not bool:
                check.gap = "incomplete"
            check.record(key, int(not row["reachable"]), rule="ntp_peer_unreachable")
        elif query == "autoupdate_versions":
            expiry = row["contract_expiry"]
            if expiry not in (None, "n/a"):
                date = datetime.strptime(" ".join(expiry.split()), "%a %b %d %Y").date()
                check.record(key, int(date < self.time.date()), rule="F-UPDATE-EXPIRED")
        elif query == "stacking":
            check.record(key, int(state != "active") + int("O" in row["flags"]),
                         rule="stack_node_outside_active_topology", detail=(state, "O" in row["flags"]))
        elif query == "mlag_peer":
            check.record(key, int(row["checkpoint_status"] != "Up"), rule="mlag_checkpoint_down")
        elif query == "routing_engine":
            check.record(key, int(percent(row["memory_used_percent"]) >= 90), rule="high_memory_utilization")
            check.record(("cpu", key), int(row["cpu_sample"] == "5_minutes" and percent(row["cpu_used_percent"]) >= 90),
                         rule="high_cpu_utilization", limits=(row["cpu_sample"],))
        elif query == "khi_performance_cpu":
            check.record(key, int(percent(row["average_5_minutes_percent"]) >= 90), rule="sustained_cpu_utilization_high")
        elif query == "khi_performance_memory":
            check.record(key, int(percent(row["current_percent"]) >= 90), rule="memory_utilization_high")
        elif query == "physical_interfaces":
            check.port(key, row["status"], row.get("speed"))
        elif query == "ethernet_info":
            check.port(key, row["physical_link"], row.get("speed"))
        elif query == "mesh_topology":
            if row["role"] not in ("mesh", "root") or (row["role"] == "mesh" and row.get("uplink_db") is None):
                check.gap = "incomplete"
            mesh = row["role"] != "root"
            check.record(key, int(mesh), label="mesh" if mesh else "root")
        elif query == "access_points":
            check.record(key, int(row.get("approved") is False))
            for field in ("role", "mesh"):
                if not row.get(field) or "<UNVERIFIED" in str(row[field]):
                    check.gap = "incomplete"
                    continue
                role = str(row[field]).casefold()
                if role in ("mesh ap", "mesh", "failed"):
                    level, label = (2, "failed") if role == "failed" else (1, "mesh")
                else:
                    level, label = 0, "root" if role in ("root ap", "root") else "non-mesh"
                check.record((key, field), level, label=label)
            for port in row.get("lan_ports") or ():
                with check.evidence():
                    for field in ("logical_link", "physical_link"):
                        check.port((key, port["interface"], field), port.get(field))
            for radio in row.get("radios") or ():
                with check.evidence():
                    if type(radio["wlan_enabled"]) is not bool:
                        check.gap = "incomplete"
                    check.record((key, radio["radio"], radio["band"]), int(not radio["wlan_enabled"]),
                                 label="enabled" if radio["wlan_enabled"] else "disabled")

    def finding(self, item):
        self.unknown += len(item.keys() - {"query", "id", "rule", "severity", "fact", "layer", "object",
                                          "sources", "mac", "data_scope"})
        if self.os in ("FortiOS", "Junos", "Ruckus Unleashed"):
            sources = item["sources"]
            query = sources[0]["query"]
            for source in sources:
                require(source.get("call", "triage_health") == "triage_health")
                if partial(source):
                    self.checks[query].gap = "incomplete"
            if "data_scope" in item:
                require(item["data_scope"] == self.scopes.get(query), "conflicting finding scope")
        else:
            query = item["query"]
        rule = item["id" if self.os == "FortiOS" else "rule"]
        if query in self.checks:
            self.checks[query].reported.add(rule)
        if query not in self.checks or rule not in RULES.get(query, ()):
            self.unknown += 1
            self.checks.setdefault(query if query in self.checks else "snapshot", Check()).gap = "unknown finding"
        elif query == "sdwan_health" and self.has_dead_link:
            # Compare the individual members below, not the aggregate finding twice.
            return
        elif rule in ("ntp_disabled", "F-NTP-UNSYNC", "ntp_not_synchronized"):
            self.checks[query].faults[rule] = 1
        else:
            self.checks[query].faults[rule] += 1


ORDER = ("worse", "new gap", "removed", "not comparable", "replaced", "still faulty", "gap", "added", "improved", "info")
URGENT = {"switch", "power", "fans", "sys_info_fan", "sys_info_power", "temperature", "environment",
          "modules", "ha_status", "ha_checksum", "conserve_state", "access_points", "sdwan_health"}


def link_change(previous, current):
    """Compare only facts present in both negotiations. Return fixed, safe labels."""
    speed_a, mode_a = previous or (None, None)
    speed_b, mode_b = current or (None, None)
    if speed_a is not None and speed_b is None:
        yield "new gap", "speed reported", "gap (speed)"
    elif speed_a is None and speed_b is not None:
        yield "added", "gap (speed)", "speed reported"
    elif speed_a != speed_b:
        yield "worse" if speed_b < speed_a else "improved", f"{speed_a:f} Mbps", f"{speed_b:f} Mbps"
    if mode_a and not mode_b:
        yield "new gap", mode_a, "gap (duplex)"
    elif mode_b and not mode_a:
        yield "added", "gap (duplex)", mode_b
    elif mode_a != mode_b:
        yield "worse" if mode_b == "half" else "improved", mode_a, mode_b


def compare_rows(query, old, new, complete, add):
    left, right = old.state(), new.state()
    a, b = old.rows, new.rows
    lost, gained = a.keys() - b.keys(), b.keys() - a.keys()
    common = a.keys() & b.keys()
    # A complete active-alarm list proves clearance by absence. An inventory
    # or a rolling event history cannot establish recovery that way.
    if query in ("events", "events_activities"):
        count = sum(max(0, r.level - a.get(k, Reading()).level) for k, r in b.items())
        if count:
            add("worse", query, "checked", "new mesh disconnect", count=count)
        return
    transient = query in ("chassis_alarms", "system_alarms", "ha_status")
    if not transient:
        if lost and (b or not new.gap):
            if query == "mesh_topology":
                add("worse", query, "present", "missing member", count=len(lost))
            else:
                add("removed", query, left, "gap (missing rows)", count=len(lost))
        if gained and (a or not old.gap):
            add("added", query, "gap (missing rows)", right, count=len(gained))

    reliable = complete and (transient or not (lost or gained))
    changed_limit = (old.limits and new.limits and old.limits != new.limits) or any(
        a[k].limits != b[k].limits for k in common)
    if changed_limit:
        add("not comparable", query, left, right + " (threshold or sample changed)")
        reliable = False
    replacements = {k for k in common if a[k].serial != b[k].serial}
    if replacements:
        if all(a[k].serial and b[k].serial for k in replacements):
            add("replaced", query, left, right, count=len(replacements))
        else:
            add("new gap", query, left, "gap (unit identity)", count=len(replacements))
        reliable = False

    # A finding already present in either the rows or the summary is not new.
    # Dead SD-WAN members have their own sequence-specific comparison.
    new_rules = new.expected - old.expected - old.reported - {"F-SDWAN-DEAD"}
    new_faults = new.faults - old.faults
    if query == "ntp_status" and old.faults["ntp_disabled"]:
        # Re-enabling NTP can leave the clock unsynchronized.
        for rule in ("ntp_not_synchronized", "F-NTP-UNSYNC"):
            new_faults.pop(rule, None)
            new_rules.discard(rule)
    worse = bool(new_faults or new_rules)
    better = bool(old.faults - new.faults)
    cooling = False
    # Multiple sensors can independently cross either limit. The new
    # presence of the warning rule alone says nothing about direction.
    if query == "temperature" and a and b:
        worse = better = False
    port_changes = Counter()
    for key in common:
        previous, current = a[key], b[key]
        if previous.label and current.label:
            if previous.label == current.label == "up":
                port_changes.update(link_change(previous.link, current.link))
            elif query == "ntp_status" and previous.detail != current.detail:
                change = "worse" if current.detail < previous.detail else "improved"
                port_changes[change, previous.label, current.label] += 1
            elif previous.level != current.level:
                change = "worse" if current.level > previous.level else "improved"
                port_changes[change, previous.label, current.label] += 1
            continue
        if current.level > previous.level or (current.level == previous.level and current.detail != previous.detail
                                              and current.level):
            worse = True
        if previous.level > current.level:
            better = True
            cooling |= bool(current.level)
    if any(change == "new gap" for change, _, _ in port_changes):
        reliable = False
    for (change, start, end), count in sorted(port_changes.items()):
        if change != "improved" or reliable:
            add(change, query, start, end, count=count)
    if any(b[k].level and (not b[k].label or query == "ntp_status") for k in gained):
        worse = True
    if worse:
        if right == "checked":
            right = "degraded"
        elif left == right:
            right += " (new or worse row)"
        add("worse", query, left, right)
    else:
        if new.faults or right == "degraded":
            if new.summary or old.summary:
                right += " (cannot rule out worsening)"
                add("still faulty", query, left, right, uncertain=True)
            else:
                add("still faulty", query, left, right)
        if reliable and better and (not new.faults or cooling or old.affected - new.affected):
            add("improved", query, left if left != "checked" else "degraded", right)


def compare_links(before, after, add):
    query = "sdwan_health"
    a, b = before.checks[query], after.checks[query]
    keys = before.links.keys() | after.links.keys()
    for key in sorted(keys, key=lambda k: (k[1], k[0], k[2] is None, k[2] or "")):
        left, right = before.links.get(key), after.links.get(key)
        if right == "dead":
            change = "still faulty" if left == right else "worse"
        elif not right:
            change = "removed"
        elif not left:
            if a.gap:
                continue
            change = "added"
        elif left == "dead" and not (a.gap or b.gap or before.partial or after.partial):
            change = "improved"
        elif left == "alive" and key in before.loss:
            if key not in after.loss:
                change, right = "new gap", "gap (packet loss)"
            elif after.loss[key] > before.loss[key]:
                start, end = Decimal(str(before.loss[key])), Decimal(str(after.loss[key]))
                change = "worse" if end >= 5 and end - start >= 5 else "info"
                left, right = (f"alive (loss {s.loss[key]}%)" for s in (before, after))
            else:
                continue
        else:
            continue
        if change in ("added", "improved") and after.loss.get(key):
            right = f"alive (loss {after.loss[key]}%)"
        add(change, query, left or "gap (missing)", right or "gap (missing)", seq=key[1])


def compare(before, after):
    require(before.target == after.target and not (
        before.device and after.device and before.device != after.device), "different targets or device identities")
    require(before.profile == after.profile, "different operating systems or profiles")
    require(before.models == after.models, "different device product or model")
    require(before.scope == after.scope and all(before.scopes[q] == after.scopes[q]
            for q in before.scopes.keys() & after.scopes.keys()), "different scope or VDOM")
    require(before.time <= after.time, "reversed capture order")
    changes = []

    def add(change, query, old, new, **details):
        changes.append(dict(change=change, check=query, before=old, after=new, **details))

    for query in sorted(before.checks.keys() | after.checks.keys()):
        default = Check() if query in ("snapshot", "account", "ha") else Check("missing")
        old = before.checks.get(query, default)
        new = after.checks.get(query, default)
        left, right = old.state(), new.state()
        if new.gap:
            if not old.gap:
                add("removed" if new.gap in ("missing", "not_applicable") else "new gap", query, left, right)
            elif old.gap != "not_applicable" or new.gap != old.gap:
                add("new gap" if old.gap == "not_applicable" else "gap", query, left,
                    right + " (cannot rule out worsening)")
        elif old.gap:
            add("added", query, left, right)

        complete = not (old.gap or new.gap or before.partial or after.partial)
        compare_rows(query, old, new, complete, add)

    if before.links or after.links:
        compare_links(before, after, add)

    changes.sort(key=lambda row: (ORDER.index(row["change"]), row["check"] not in URGENT, row["check"]))
    return {"changes": changes, "not_assessed": sorted(before.not_assessed | after.not_assessed),
            "unknown_fields": {"before": before.unknown, "after": after.unknown},
            "regression": any(row["change"] in ("worse", "new gap", "removed", "gap", "not comparable", "replaced")
                              or row.get("uncertain") for row in changes)}


def render(report):
    lines = []
    for row in report["changes"]:
        label = row["check"]
        if "seq" in row:
            label += f' seq {row["seq"]}'
        if "count" in row:
            label += f' ({row["count"]} {"row" if row["count"] == 1 else "rows"})'
        lines.append(f'{row["change"]:12} {label}  {row["before"]} -> {row["after"]}')
    if not lines:
        lines.append("No changes, faults or gaps in the evaluated checks.")
    if report["not_assessed"]:
        lines.append("Not assessed  " + ", ".join(report["not_assessed"]))
    counts = report["unknown_fields"]
    if any(counts.values()):
        lines.append(f'Ignored unknown fields (before {counts["before"]}, after {counts["after"]}).')
    return "\n".join(lines)


class Parser(argparse.ArgumentParser):
    def print_help(self, file=None):
        # argparse suppresses write errors. Let the CLI handle them like report errors.
        if file is None:
            file = sys.stdout
        file.write(self.format_help())

    def error(self, message):
        self.exit(2, "health_diff: invalid arguments (use --help)\n")


def main():
    parser = Parser(description=__doc__, allow_abbrev=False, epilog=(
        "Exit codes: 0 no worsening in comparable checks, 1 worsening, gap or uncertainty, "
        "2 invalid arguments, incompatible input or I/O error."))
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    args = parser.parse_args()
    try:
        snapshots = []
        for side in ("before", "after"):
            try:
                snapshots.append(Snapshot(load(getattr(args, side))))
            except (KeyError, AttributeError, IndexError, TypeError, ValueError, OverflowError):
                raise InputError(f"{side}: {INVALID}") from None
        report = compare(*snapshots)
    except InputError as error:
        print(f"health_diff: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True) if args.json else render(report))
    return int(report["regression"])


if __name__ == "__main__":
    try:
        try:
            sys.exit(main())
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
    except OSError:
        # Prevent another flush during shutdown from replacing exit 2 with 120.
        try:
            os.write(2, b"health_diff: cannot write output\n")
        except OSError:
            pass
        os._exit(2)
