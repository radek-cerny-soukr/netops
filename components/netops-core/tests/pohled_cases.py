"""Inputs of the pinned tests of the m-pohled modules (Core ``disclosure.derived_strict``, ``disclosure.config_strict``,
``disclosure.device_logs``, ``config_limits`` and the Fortinet ``logs``).

``evaluate(impl, table, normalizer)`` runs every case through ``impl`` (one adapter per implementation) and returns a
JSON-compatible document.  The pins in ``fixtures/pohled_pins.json`` are that document computed by the 1.0.23
Helper functions; the test compares the Core functions with them, and the one-off parity script compares both live.
This module imports nothing of a role.
"""
from __future__ import annotations

import json

from netops_core.disclosure_strict.projection import Projection, Provenance

# profile -> visibility class -> catalogue query of that class (chosen from the 1.0.23 catalogue, pinned)
PROFILES = ("cisco_ios", "fortinet")
CLASSES = ("facts", "config", "log", "opaque")

LOG_TEXT = ("Dec 15 10:00:00: %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down\n"
            "Dec 15 10:00:05: %SEC-6-IPACCESSLOGP: list 101 denied tcp 198.51.100.9(1234) -> 192.0.2.1(22)\n")
FACTS_TEXT = "Interface Gi1/0/1 is up\nVLAN 10 name users\n"
OPAQUE_TEXT = "banner motd secret-banner-text\n"
CONFIG_TEXT = "hostname core1\ninterface Gi1/0/1\n description uplink to pw-demo\nenable secret 5 $1$abcd$hashvalue\n"
FORTI_CONFIG = ('config system global\n    set hostname "fw1"\n    set admintimeout 30\nend\n'
                'config system admin\n    edit "admin"\n        set password ENC SH2abcdefghijklmnop\n    next\nend\n')
EMPTY_REDACTED = "pw-demo leaked line"

# (profile, class or None, text, kind override ("" = by the catalogue), use query)
READS = [
    ("cisco_ios", "facts", FACTS_TEXT, ""),
    ("cisco_ios", "log", LOG_TEXT, ""),
    ("cisco_ios", "opaque", OPAQUE_TEXT, ""),
    ("cisco_ios", "config", CONFIG_TEXT, ""),
    ("fortinet", "facts", "FortiGate-60F v7.6.8 build3744\nHA mode: standalone\n", ""),
    ("fortinet", None, FORTI_CONFIG, "config"),
    ("cisco_ios", None, "recipe output line one\nrecipe output line two\n", "config"),   # a configuration read
    ("cisco_ios", None, "recipe text of a log\n" + LOG_TEXT, "log"),
    ("cisco_ios", None, "text without a class\n", None),
    ("cisco_ios", None, "", ""),
    ("cisco_ios", "nosuchquery", "text of an unknown query\n", ""),
]
KNOWN = ["gi1/0/1", ["192.0.2.1", ("uplink",)], 5, "", ["", ["nested-value"]]]
REDACTED = [EMPTY_REDACTED, "  ", 5]

SOURCE_SETS = {"all": list(range(len(READS))), "facts": [0, 4], "log": [1], "opaque": [2], "none": []}


def _evidence(table):
    log_q, facts_q, opaque_q = (table["cisco_ios"][name] for name in ("log", "facts", "opaque"))
    return [
        {"query": log_q, "untrusted_device_output": LOG_TEXT + "Dec 15 10:00:09: %LINK-3-UPDOWN: unseen line\n"},
        {"query": facts_q, "untrusted_device_output": FACTS_TEXT},
        {"query": opaque_q, "untrusted_device_output": OPAQUE_TEXT},
        {"query": "never-read", "untrusted_device_output": "line of a query the call did not read\n"},
        {"untrusted_device_output": FACTS_TEXT + "a line no read shows\n"},
    ]


def results(table):
    return {
        "triage": {
            "verdict": "degraded", "ok": True, "target": "core1", "platform": "cisco_ios", "status": "ok",
            "interface": "Gi1/0/1", "vlan": "10", "vdom": "root", "current_vdom": "vdom-a", "vrf": "default",
            "virtual_server": "vs-1", "prefix": "192.0.2.0/24", "mac": "aa:bb:cc:dd:ee:ff",
            "findings": [{"id": "F1", "severity": "warning", "text": "Interface Gi1/0/1 is up",
                          "detail": "description uplink to pw-demo"},
                         {"id": "H-WIFI-AP-LAST-FAILURE", "text": "AP failed: banner motd secret-banner-text"}],
            "vantage": "from the helper", "next_steps": ["check Gi1/0/1", "look at banner motd secret-banner-text"],
            "version": "v7.6.8 build 3744", "note": "line one\nVLAN 10 name users\nunseen line here",
            "hypotheses": [{"text": "uplink to pw-demo"}], "free": "VLAN 10 name users",
            "identity": {"hostname": "core1", "serial": "SN-0001"},
            "data_scopes": {"read-1": "interfaces of core1", "read-2": "banner motd secret-banner-text"},
            "evidence": _evidence(table), "counters": {"in": 5, "out": 7}, "empty": [], "none": None,
        },
        "clean": {"verdict": "ok", "text": "Interface Gi1/0/1 is up", "interface": "Gi1/0/1", "n": 3},
        "logline": {"entry": LOG_TEXT.splitlines()[1], "kept": LOG_TEXT.splitlines()[0]},
        "short": {"verdict": "ok", "text": "Interface Gi1/0/1 is up", "interface": "Gi1/0/9", "n": 3},
        "list": ["Interface Gi1/0/1 is up", ["VLAN 10 name users"], ("plain", "banner motd secret-banner-text")],
        "string": "uplink to pw-demo",
    }


MESSAGES = ["unknown interface 'Gi1/0/1' on target", "refused 'banner motd secret-banner-text' for core1",
            "no quotes at all", "quote \"uplink to pw-demo\" and 'x' and 'Gi1/0/1'", "unhidden 'a line no read shows'"]

FTP = [
    {"ok": True, "entries": [{"name": "backup.cfg", "size": 10}]},
    {"ok": False, "error_type": "error_perm", "error": "550 Permission denied for admin"},
    {"ok": False, "error_type": "timeout", "error": "timed out"},
    {"ok": False, "error": "no type given"},
    {"ok": False, "error_type": 5, "error": "numeric type"},
    {"ok": False, "error_type": "error_temp"},
    "not a dict",
]
SNMP = [
    {"ok": True, "values": [{"oid": "1.3.6.1.2.1.1.1.0", "value": "Cisco IOS Software"}, {"oid": "1.3"}, "odd"]},
    {"ok": True, "values": "bad"}, {"ok": True}, [], "x",
]
WIFI = {
    "ok": True, "events": [{"time": "10:00", "id": "1", "message": "client alice joined", "user": "alice"},
                           {"message": "", "user": "bob"}],
    "aps": [{"name": "ap-1", "last_failure": "radio crashed at 10:00", "wlans": [{"ssid": "x", "description": "guest net"}]}],
    "findings": [{"id": "H-WIFI-AP-LAST-FAILURE", "text": "AP reports a failure", "detail": "n/a"},
                 {"id": "F2", "text": "user alice had a problem", "fact": "10 clients"},
                 {"id": "F3", "text": "abc", "detail": "short abc kept"}],
    "hypotheses": [{"id": "H2", "text": "guest net is broken"}],
}
# A three character user name hidden in the event body is hidden in the findings that quote it as a whole word;
# a word that only holds the same characters stays.
WIFI_SHORT = {
    "ok": True, "events": [{"time": "10:00", "message": "client joined", "user": "bob"},
                           {"time": "10:01", "message": "client left", "user": "ab"}],
    "findings": [{"id": "F1", "text": "user bob had a problem"},
                 {"id": "F2", "text": "the bobcat and Bobby are fine", "detail": "(bob)"},
                 {"id": "F3", "text": "port 7 is up", "fact": "user ab is there"}],
}
# A numeric user name (a room number) is hidden in the findings that quote it; the same number of another field stays.
WIFI_NUMERIC = {
    "ok": True, "events": [{"time": "10:00", "message": "204", "user": "204"}],
    "findings": [{"id": "F1", "text": "user 204 had a problem", "detail": "(204)"},
                 {"id": "F2", "text": "vlan 2040 and 1204 are fine", "fact": "x204"}],
}
WIFI_NUMBER = {"ok": True, "events": [{"time": "10:00", "message": "204", "user": "bob"}],
               "findings": [{"id": "F1", "text": "vlan 204 has 204 clients"}]}
WIFI_LOG = {"ok": True, "events": [{"time": "10:00", "message": "client joined", "user": "alice"}]}
WIFI_PLAIN = {"ok": True, "findings": [{"id": "F1", "text": "all fine"}], "events": []}
VPC = {
    "ok": True, "peers": [
        {"target": "a", "consistency": {"parameters": {"mtu": {"local": "9216", "peer": "1500", "type": "global"},
                                                      "stp": {"local": "", "peer": ["x", {"y": "z"}]}, "odd": "text",
                                                      "number": 5}}},
        {"target": "b", "consistency": {"parameters": "none"}}, {"target": "c"}, "peer"],
    "message": "free text", "description": "vpc domain 1"}
VPC_PLAIN = {"ok": True, "peers": []}


def located_results(table):
    facts_q, opaque_q = table["cisco_ios"]["facts"], table["cisco_ios"]["opaque"]
    nodes = [{"id": "n1", "platform": "cisco_ios"}, {"id": "n2", "platform": "nosuchplatform"}, "bad"]
    return {
        "facts": {"nodes": nodes, "records": [{"profile": "cisco_ios", "query": facts_q, "description": "port to pc"}]},
        "opaque": {"nodes": nodes, "message": "m",
                   "records": [{"profile": "cisco_ios", "query": opaque_q, "description": "port to pc",
                                "untrusted_device_output": "line"}],
                   "text": "uses port to pc"},
        "node": {"nodes": nodes, "records": [{"node": "n1", "query": facts_q}, {"node": "n2", "query": facts_q},
                                              {"node": "zz", "query": opaque_q}]},
        "noprofile": {"records": [{"query": facts_q, "description": "d"}]},
        "nested": {"platform": "cisco_ios", "items": [{"query": "nosuchquery"}, [{"platform": "fortinet",
                                                                                 "query": table["fortinet"]["facts"]}]]},
        "plain": {"records": []}, "notadict": [1],
    }


# ---- configuration (config_limits, config_strict)
LIMIT_MAPPINGS = [
    {}, {"section_bytes": 1024}, {"idle_seconds": 5, "total_seconds": 10}, {"idle_seconds": 11, "total_seconds": 10},
    {"section_bytes": 0}, {"section_bytes": True}, {"section_bytes": 64 * 1024 * 1024 + 1},
    {"physical_line_bytes": 2_000_000}, {"logical_record_bytes": 4, "physical_line_bytes": 8},
    {"all_bytes": 1000, "section_bytes": 2000}, {"unknown": 1}, "text", None,
]
COVERAGE_PLATFORMS = ["fortios", "fortinet", "fortiadc", "cisco_ios", "ruckus_unleashed", "juniper_junos", "nope", ""]
PROJECT_CASES = [("fortios", FORTI_CONFIG, [7, 6, 8], "read"), ("fortiadc", "config system global\nend\n", [7, 6, 7], "read"),
                 ("cisco_ios", CONFIG_TEXT, [17, 9], "read"), ("ruckus_unleashed", "Ruckus config\n", [200, 1], "read")]
BACKUP_RESULTS = [
    {"ok": True, "target": "fw1", "platform": "fortios", "status": "stored", "snapshot_id": "s1", "path": "/x",
     "untrusted_device_output": "secret", "retry_after_seconds": 3},
    {"ok": False, "target": "sw", "platform": "cisco_ios", "error_code": "refused", "reason": "r"},
    {"ok": True, "platform": 5}, {"ok": True}, "not a dict", None,
]
COUNT_TEXT = "+added one\n-removed one\n context\n+hidden added\n-hidden removed\n+another added\n"


def count_projection():
    lines = COUNT_TEXT.splitlines(True)
    provenance = tuple(Provenance("marker" if "hidden" in line else "same", (number, number + 1), "x")
                       for number, line in enumerate(lines))
    return Projection(COUNT_TEXT, provenance, (Provenance("drop", (7, 10), "u"), Provenance("drop", (12, 13), "u")),
                      "layer", "allowlist")


class Content:
    """A stand-in of a stored configuration text (the duck type ``whole_text`` reads)."""
    text = "0123456789\nabcdef"
    total = len(text)

    def page(self, offset, limit):
        return self.text[offset:offset + limit], None


def describe_projection(projection):
    if projection is None:
        return None
    return {"text": projection.text, "provenance": [[p.kind, list(p.source), p.reason] for p in projection.provenance],
            "dropped": [[p.kind, list(p.source), p.reason] for p in projection.dropped],
            "strict_layer": projection.strict_layer, "coverage": projection.coverage, "refused": projection.refused}


def describe_source(source):
    return {"platform": source.platform, "kind": source.kind, "text": source.text, "view": source.view,
            "lines": {key: [body, [item.kind, list(item.source), item.reason]] for key, (body, item) in source.lines.items()},
            "query": source.query}


# ---- device logs
UNPARSED_LINES = ["line with SECRETVALUE inside", "plain line", "second SECRETVALUE"]


def log_results():
    structured = {"ok": True, "platform": "cisco_ios", "query": "log_history", "untrusted_device_output": "text",
                  "log_history": {"unparsed_lines_text": list(UNPARSED_LINES), "count": 3}}
    text = json.dumps(structured, separators=(",", ":"))
    other = json.dumps({**structured, "query": "other"}, separators=(",", ":"))
    return {
        "structured_and_text": {"structuredContent": structured, "content": [{"type": "text", "text": text}]},
        "foreign_text": {"structuredContent": structured,
                         "content": [{"type": "text", "text": other}, {"type": "image"}, "x",
                                     {"type": "text", "text": 5}, {"type": "text", "text": "not json"}]},
        "no_content": {"structuredContent": structured},
        "empty": {"structuredContent": {**structured, "log_history": {"unparsed_lines_text": []}}},
        "not_strings": {"structuredContent": {**structured, "log_history": {"unparsed_lines_text": [1, "a"]}}},
        "no_coverage": {"structuredContent": {"ok": True}},
        "not_dict_coverage": {"structuredContent": {"ok": True, "log_history": "x"}},
        "unicode": {"structuredContent": {**structured, "log_history": {"unparsed_lines_text": ["é SECRETVALUE"]}},
                    "content": [{"type": "text", "text": json.dumps(
                        {**structured, "log_history": {"unparsed_lines_text": ["é SECRETVALUE"]}}, separators=(",", ":"))}]},
    }


# Fortinet log reads (the Fortinet branch of ``strip_log_output``): the output text of a read with a secret value in the
# middle of text that is not secret, and the same text in the structured result and in its JSON text item.
FT_SECRET = "SECRETVALUE"
FT_OUTPUTS = {
    "wifi_events": "date=2026-12-15 time=10:00:00 logid=0104043573 msg=\"client joined\" user=alice psk=SECRETVALUE ssid=guest\n"
                   "date=2026-12-15 time=10:00:05 logid=0104043574 msg=\"client left\" user=alice\n",
    "log_files": "log-file-1.log  size 120\nlog-file-2.log  token=SECRETVALUE;end\n",
    "recipe_logs": "2026-12-15 admin login from 192.0.2.9 key=SECRETVALUE ok <REDACTED> done\n",
    "other": "plain output without a log, SECRETVALUE stays for the generic redaction\n",
}


def ft_log_results():
    def result(platform, query, output, recipe=None):
        structured = {"ok": True, "platform": platform, "query": query, "untrusted_device_output": output,
                      "total_bytes": 100, "offset": 0, "returned_bytes": 50, "next_offset": 50,
                      "content_sha256": "0" * 64}
        if recipe is not None:
            structured["recipe"] = recipe
        text = json.dumps(structured, separators=(",", ":"))
        return {"structuredContent": structured, "content": [{"type": "text", "text": text}]}

    return {
        "ssh_wifi_events": ("ssh_read", result("fortinet", "wifi_events", FT_OUTPUTS["wifi_events"])),
        "ssh_adc_log_files": ("ssh_read", result("fortiadc", "log_files", FT_OUTPUTS["log_files"])),
        "ssh_not_a_log": ("ssh_read", result("fortinet", "system_status", FT_OUTPUTS["other"])),
        "ssh_other_platform": ("ssh_read", result("cisco_ios", "wifi_events", FT_OUTPUTS["other"])),
        "diag_logs": ("fortios_diagnostics", result("fortinet", "diagnostics", FT_OUTPUTS["recipe_logs"], "logs")),
        "diag_adc_recipe": ("fortios_diagnostics", result("fortiadc", "diagnostics", FT_OUTPUTS["log_files"],
                                                         "waf_attack_logs")),
        "diag_not_a_log": ("fortios_diagnostics", result("fortinet", "diagnostics", FT_OUTPUTS["other"], "ping")),
        "no_output": ("ssh_read", {"structuredContent": {"ok": True, "platform": "fortinet", "query": "wifi_events"}}),
        "no_structured": ("ssh_read", {"content": []}),
    }


IS_LOG = [("cisco_ios", "log_history"), ("cisco_ios", "other"), ("fortinet", "crash_log"), ("fortiadc", "log_files"),
          ("fortiadc", "crash_log"), ("nope", "log_history"), (None, "log_history"), ("cisco_ios", None), (5, 5)]
RECIPES = ["logs", "system_event_logs", "waf_attack_logs", "health_check_event_logs", "admin_event_logs",
           "configuration_event_logs", "slb_http_traffic_logs", "slb_layer4_traffic_logs", "ping", "", None, 5]


def evaluate(impl, table, normalizer):
    """The document of all outputs of ``impl`` (an adapter with the methods used below)."""
    out = {}
    reads = []
    for profile, cls, text, kind in READS:
        query = table[profile].get(cls) if cls in CLASSES else cls
        reads.append((profile, query, text, kind))
    def view(profile, query, text, kind):
        kind = impl.visibility(profile, query) if kind == "" and query else (None if kind == "" else kind)
        return describe_projection(impl.strict_view(profile, kind, text, query if kind == "config" else None))

    out["strict_view"] = [view(*read) for read in reads]
    sets = {}
    for name, picks in SOURCE_SETS.items():
        sources = [impl.read_source(*reads[i]) for i in picks]
        sources = [item for item in sources if item is not None]
        sources += impl.known_sources(KNOWN) + impl.redacted_sources(REDACTED)
        sets[name] = sources
    out["sources"] = {name: [describe_source(item) for item in sources] for name, sources in sets.items()}
    out["project"] = {f"{name}/{label}": impl.project(result, sources)
                      for name, sources in sets.items() for label, result in results(table).items()}
    out["error_text"] = {f"{name}/{index}": impl.error_text(message, sources)
                         for name, sources in sets.items() for index, message in enumerate(MESSAGES)}
    out["strict_result"] = {name: impl.strict_result(results(table)["triage"], sources) for name, sources in sets.items()}
    out["values_text"] = [impl.values_text(value) for value in (
        {"b": ["x", {"c": "d"}], 5: "five", "e": (1, "t")}, "s", 5, [], {"a": None})]
    tables = [({"sources": [{"query": table["cisco_ios"]["facts"]}, {"query": table["fortinet"]["facts"]}]}, None),
              ({"sources": [{"query": table["cisco_ios"]["facts"]}, {"query": table["cisco_ios"]["log"]}]}, None),
              ({"sources": [{"query": 5}, "x"]}, None), ({"sources": []}, None), ({"sources": "x"}, None), ({"x": 1}, None),
              ({"a": "b"}, table["cisco_ios"]["log"]), ({"a": "b"}, "nosuchquery")]
    out["table_kind"] = [impl.table_kind("cisco_ios", result, query) for result, query in tables]
    out["facts"] = [impl.facts(item) for item in FTP[:1] + SNMP[2:4] + ["x"]]
    out["ftp_list"] = [impl.ftp_list(item) for item in FTP]
    out["snmp"] = [impl.snmp(item) for item in SNMP]
    out["wifi_triage"] = [impl.wifi_triage(item) for item in (WIFI, WIFI_LOG, WIFI_PLAIN, WIFI_SHORT, "x", WIFI_NUMERIC, WIFI_NUMBER)]
    out["vpc_compare"] = [impl.vpc_compare(item) for item in (VPC, VPC_PLAIN, "x")]
    out["located"] = {name: impl.located(value) for name, value in located_results(table).items()}
    out["source_classes"] = {name: sorted(impl.source_classes(value), key=str)
                             for name, value in located_results(table).items() if isinstance(value, dict)}
    out["profile_of"] = [impl.profile_of(value) for value in ("cisco_ios", "fortinet", "nosuchplatform", 5, None)]
    # configuration
    out["limits"] = [impl.limits(value) for value in LIMIT_MAPPINGS]
    out["coverage"] = [impl.coverage(platform) for platform in COVERAGE_PLATFORMS]
    out["project_config"] = [describe_projection(impl.project_config(*case)) for case in PROJECT_CASES]
    out["backup_view"] = [impl.backup_view(item) for item in BACKUP_RESULTS]
    out["device_counts"] = impl.device_counts(count_projection())
    out["whole_text"] = impl.whole_text(Content())
    # logs
    out["strip_unparsed"] = {name: impl.strip_unparsed(value) for name, value in log_results().items()}
    out["ft_strip_log"] = {name: impl.ft_strip_log(tool, value) for name, (tool, value) in ft_log_results().items()}
    out["is_log_query"] = [impl.is_log_query(platform, query) for platform, query in IS_LOG]
    out["is_log_recipe"] = [impl.is_log_recipe(value) for value in RECIPES]
    out["ft_log_queries"] = impl.ft_log_queries()
    return json.loads(json.dumps(out, default=_default, sort_keys=True))


def _default(value):
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if isinstance(value, tuple):
        return list(value)
    raise TypeError(type(value))
