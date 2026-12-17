"""Scenarios of the FortiOS REST reads and the schema read (plugin modules wifi_reads and schema_operation).

The scenarios and the fakes of the injected role services are shared by the test (which compares the plugin
functions with the pinned results in fixtures/ft_wifi_reads_pinned.json) and by the one-off parity run against
the original role functions (which produced those pinned results). Nothing here imports a role.
"""
from __future__ import annotations

import copy
import json
import re
from types import SimpleNamespace

NOW = "2026-12-15T10:00:00+00:00"
TOKEN = "tok-SECRET-0001"
PASSWORD = "pw-SECRET-0002"


def auth(platform="fortinet", token=TOKEN, **extra):
    fields = dict(ssh_platform=platform, fortios_rest_token=token, secret=PASSWORD, alias="fg1", wifi_thresholds=None,
                  enabled_queries=("client_list",), redaction_secrets=("pw-SECRET-0002",))
    fields.update(extra)
    return SimpleNamespace(**fields)


def fake_sanitize(value, secrets):
    text = json.dumps(value)
    for secret in secrets:
        text = text.replace(secret, "<REDACTED>")
    return json.loads(text)


class World:
    """The role services of one scenario; every call is logged."""

    def __init__(self, answers=None, before=None, rest=None, egress=None):
        self.answers = answers or {}
        self.before = before
        self.RestError = rest
        self.Egress = egress
        self.log = []

    def _failure(self, spec):
        kind, *args = spec
        if kind == "rest":
            return self.RestError(args[0], "rest failure", http_status=args[1])
        return {"egress": lambda: self.Egress("egress"), "timeout": lambda: TimeoutError("late"),
                "os": lambda: OSError("down"), "value": lambda: ValueError("bad"),
                "type": lambda: TypeError("t"), "attribute": lambda: AttributeError("a")}[kind]()

    def read(self, endpoint, **options):
        self.log.append(["get", endpoint, options])
        answer = self.answers[endpoint]
        if isinstance(answer, list) and answer and answer[0] == "raise":
            raise self._failure(answer[1:])
        return copy.deepcopy(answer)

    def before_read(self, auth_, endpoint):
        self.log.append(["before", endpoint])
        return self.before(endpoint)

    def now(self):
        return NOW


def answer(records, unparsed=0, **extra):
    return {"ok": True, "records": records, "endpoint": "x", "unparsed_rows": unparsed,
            "content_sha256": "sha-%d" % len(json.dumps(records, sort_keys=True)), **extra}


M = "/api/v2/monitor/wifi/"
DEV = "/api/v2/monitor/user/device/query"
POL = "/api/v2/monitor/firewall/policy"
SW_STATUS = "/api/v2/monitor/switch-controller/managed-switch/status"
SW_HEALTH = "/api/v2/monitor/switch-controller/managed-switch/health-status"
LOG = "/api/v2/log/memory/event/wireless?rows=200&filter=subtype%3D%3Dwireless&filter=stamac%3D%3D00:00:5e:00:53:01"


def client(mac, ap_id, ssid="corp", ip="192.0.2.5", host="unknown", radio=1):
    return {"mac": mac, "ap_id": ap_id, "ap_name": ap_id, "ssid": ssid, "ip": ip, "hostname": host, "os": "unknown",
            "vendor": "unknown", "device_type": "unknown", "identity_sources": {}, "radio": radio}


def ap(serial, name, wtp, radios, addr="198.51.100.1"):
    return {"serial": serial, "name": name, "wtp_id": wtp, "local_addr": addr, "radio": radios}


def radio(rid, chan, band="5ghz", width=80):
    return {"radio_id": rid, "oper_chan": chan, "band": band, "channel_width_mhz": width}


CLIENTS = [client("00:00:5e:00:53:01", "FAP1", host="unknown"), client("00:00:5e:00:53:02", "FAP2", ssid="guest", ip="192.0.2.6", host="Phone"),
           client("00:00:5e:00:53:03", None, ssid="corp", ip="192.0.2.7", host="unknown")]
APS = [ap("FAP1", "lobby", "w1", [radio(1, 36)]), ap("FAP2", "hall", "w2", [radio(1, 100, "5ghz", None), radio(2, 6, "24ghz", 20)]),
       ap("FAP3", "lobby", "w3", [radio(1, 44)], "198.51.100.3")]
DEVICES = [{"mac": "00:00:5E:00:53:01", "hostname": "laptop1", "os_name": "Windows", "hardware_vendor": "Dell",
            "hardware_type": "PC"}, {"mac": "00:00:5e:00:53:09", "hostname": "x"}]
ROGUE = [{"mac": "00:00:5e:00:53:11", "ssid": "evil", "signal_strength": -60, "band": "5ghz"},
         {"mac": "00:00:5e:00:53:12", "ssid": "far", "signal_strength": -90, "band": "5ghz"},
         {"mac": "00:00:5e:00:53:13", "ssid": "other", "signal_strength": -50, "band": "24ghz"}]
INTERFERING = [{"mac": "00:00:5e:00:53:11", "ssid": "evil", "signal_strength": -70, "band": "5ghz"},
               {"mac": "00:00:5e:00:53:14", "ssid": "n", "signal_strength": -40, "band": "24ghz"}]
POLICIES = [{"policy_id": 3, "state": "ok", "unused_candidate": True}, {"policy_id": 1, "state": "ok", "unused_candidate": False},
            {"policy_id": 2, "state": "incomplete", "unused_candidate": False}]
SWITCHES = [{"serial": "S1", "switch_id": "S1", "status": "Connected", "state": "Authorized", "ip": "192.0.2.2"},
            {"serial": "S2", "switch_id": "S2", "status": "Disconnected", "state": "Authorized", "ip": None}]
HEALTH = [{"serial": "S1", "uptime_seconds": 100, "health": "good", "temperature_sensors": [{"sensor": "A", "celsius": 40.0}]}]


def ok_rest(**more):
    base = {M + "client": answer(CLIENTS), M + "managed_ap": answer(APS), DEV: answer(DEVICES, 1),
            M + "rogue_ap": answer(ROGUE), M + "interfering_ap": answer(INTERFERING), M + "ap_status": answer([{"up": 2}]),
            POL: answer(POLICIES, 1, firmware_support={"status": "tested"}), SW_STATUS: answer(SWITCHES),
            SW_HEALTH: answer(HEALTH), LOG: answer([{"event": "assoc"}])}
    base.update(more)
    return base


def fail(*spec):
    return ["raise", *spec]


# name, unit, call arguments, answers, before_read mode ("none", "seconds", "stop")
SCENARIOS = [
    ("rest_unsupported_platform", "rest_result", {"platform": "arista_eos", "reads": [["records", M + "client"]]}, {}, "none"),
    ("rest_no_token", "rest_result", {"token": None, "reads": [["records", M + "client"]]}, {}, "none"),
    ("rest_two_reads", "rest_result", {"reads": [["records", M + "client"], ["access_points", M + "managed_ap"]]}, ok_rest(), "none"),
    ("rest_secrets_in_records", "rest_result", {"reads": [["records", M + "client"], ["access_points", M + "managed_ap"]]},
     ok_rest(**{M + "client": answer([{**client("00:00:5e:00:53:01", "FAP1", host="host-" + TOKEN + "-x"),
                                       "note": PASSWORD, "nested": {"list": [TOKEN, "keep-me", {"deep": PASSWORD}]}}]),
                M + "managed_ap": answer([{"name": "FAP1", "radio": [{"id": 1, "label": "r-" + PASSWORD}]}])}), "none"),
    ("rest_policy_with_firmware", "rest_result", {"reads": [["records", POL]]}, ok_rest(), "none"),
    ("rest_budget_seconds", "rest_result", {"reads": [["records", M + "client"], ["access_points", M + "managed_ap"]]}, ok_rest(), "seconds"),
    ("rest_budget_stops", "rest_result", {"reads": [["records", M + "client"]]}, ok_rest(), "stop"),
    ("rest_tls_pin", "rest_result", {"reads": [["records", M + "client"]]}, {M + "client": fail("rest", "tls_pin_mismatch", None)}, "none"),
    ("rest_auth_status", "rest_result", {"reads": [["records", M + "client"]]}, {M + "client": fail("rest", "authentication_failed", 401)}, "none"),
    ("rest_other_code", "rest_result", {"reads": [["records", M + "client"]]}, {M + "client": fail("rest", "unparsed_envelope", 200)}, "none"),
    ("rest_egress", "rest_result", {"reads": [["records", M + "client"]]}, {M + "client": fail("egress")}, "none"),
    ("rest_timeout", "rest_result", {"reads": [["records", M + "client"]]}, {M + "client": fail("timeout")}, "none"),
    ("rest_oserror", "rest_result", {"reads": [["records", M + "client"]]}, {M + "client": fail("os")}, "none"),
    ("rest_valueerror", "rest_result", {"reads": [["records", M + "client"]]}, {M + "client": fail("value")}, "none"),
    ("rest_second_fails", "rest_result", {"reads": [["records", M + "client"], ["access_points", M + "managed_ap"]]},
     ok_rest(**{M + "managed_ap": fail("rest", "http_server_error", 500)}), "none"),
    ("clients_joined", "clients_result", {}, ok_rest(), "none"),
    ("clients_filtered_ssid_ap", "clients_result", {"ssid": "corp", "ap": "FAP1"}, ok_rest(), "none"),
    ("clients_by_mac_ip", "clients_result", {"mac": "00:00:5e:00:53:01", "ip": "192.0.2.5"}, ok_rest(), "none"),
    ("clients_by_name", "clients_result", {"name": "PHONE"}, ok_rest(), "none"),
    ("clients_ambiguous_ap", "clients_result", {}, ok_rest(**{M + "client": answer([client("00:00:5e:00:53:05", "lobby")])}), "seconds"),
    ("clients_ambiguous_ap_no_budget", "clients_result", {}, ok_rest(**{M + "client": answer([client("00:00:5e:00:53:05", "lobby")])}), "none"),
    ("clients_ap_read_fails", "clients_result", {"name": "x", "ssid": "corp"}, ok_rest(**{M + "managed_ap": fail("rest", "timeout", None)}), "none"),
    ("clients_identity_fails", "clients_result", {}, ok_rest(**{DEV: fail("rest", "authorization_failed", 403)}), "none"),
    ("clients_bad_filter", "clients_result", {"ssid": ""}, ok_rest(), "none"),
    ("clients_bad_mac", "clients_result", {"mac": "AA:BB"}, ok_rest(), "none"),
    ("hits_all", "policy_hits", {}, ok_rest(), "none"),
    ("hits_unused", "policy_hits", {"unused_only": True, "limit": 5, "offset": 1, "max_bytes": 2000}, ok_rest(), "none"),
    ("hits_empty", "policy_hits", {}, ok_rest(**{POL: answer([])}), "none"),
    ("hits_not_bool", "policy_hits", {"unused_only": 1}, ok_rest(), "none"),
    ("hits_bad_page", "policy_hits", {"limit": 0}, ok_rest(), "none"),
    ("hits_read_fails", "policy_hits", {}, {POL: fail("rest", "rate_limited", 429)}, "none"),
    ("switch_both", "fortiswitch_overview", {}, ok_rest(), "none"),
    ("switch_health_fails", "fortiswitch_overview", {}, ok_rest(**{SW_HEALTH: fail("rest", "http_server_error", 503)}), "none"),
    ("switch_status_fails", "fortiswitch_overview", {}, ok_rest(**{SW_STATUS: fail("timeout")}), "none"),
    ("rogue_scoped", "wifi_rogue", {}, ok_rest(), "none"),
    ("rogue_scoped_ap_mac", "wifi_rogue", {"ap": "FAP1", "mac": "00:00:5e:00:53:01", "limit": 10, "min_signal": -65}, ok_rest(), "none"),
    ("rogue_scoped_mac_other_radio", "wifi_rogue", {"mac": "00:00:5e:00:53:02"}, ok_rest(), "none"),
    ("rogue_scoped_ap_only", "wifi_rogue", {"ap": "lobby"}, ok_rest(), "none"),
    ("rogue_full", "wifi_rogue", {"full": True}, ok_rest(), "none"),
    ("rogue_full_min_signal", "wifi_rogue", {"full": True, "min_signal": -60, "offset": 2, "max_bytes": 3000}, ok_rest(), "none"),
    ("rogue_context_fails", "wifi_rogue", {}, ok_rest(**{M + "managed_ap": fail("rest", "tls_verification_failed", None)}), "none"),
    ("rogue_read_fails", "wifi_rogue", {}, ok_rest(**{M + "interfering_ap": fail("os")}), "none"),
    ("rogue_bad_limit", "wifi_rogue", {"limit": 501}, ok_rest(), "none"),
    ("rogue_bad_signal", "wifi_rogue", {"min_signal": 5}, ok_rest(), "none"),
    ("rogue_bad_mac", "wifi_rogue", {"mac": "nope"}, ok_rest(), "none"),
    ("rogue_full_not_bool", "wifi_rogue", {"full": "yes"}, ok_rest(), "none"),
    ("get_plain", "wifi_get", {"endpoint": M + "client"}, {}, "none"),
    ("get_budget", "wifi_get", {"endpoint": M + "client", "budget_seconds": 2.5}, {}, "none"),
    ("get_planned_cancel", "wifi_get", {"endpoint": M + "client", "planned": True, "cancel": True}, {}, "none"),
    ("get_planned_no_budget", "wifi_get", {"endpoint": M + "client", "planned": True}, {}, "none"),
    ("get_policy_tested", "wifi_get", {"endpoint": POL, "version": "v8.0.2"}, {}, "none"),
    ("get_policy_untested", "wifi_get", {"endpoint": POL, "version": "7.6.0"}, {}, "none"),
    ("get_policy_no_version", "wifi_get", {"endpoint": POL, "version": None}, {}, "none"),
    ("triage_mac", "triage", {"mac": "00:00:5e:00:53:01"}, ok_rest(), "none"),
    ("triage_ip_summary", "triage", {"ip": "192.0.2.5", "summary": True}, ok_rest(), "none"),
    ("triage_name_no_token", "triage", {"name": "laptop1", "token": None, "history_limit": 5, "history_offset": 2}, ok_rest(), "none"),
    ("triage_failed_run", "triage", {"mac": "00:00:5e:00:53:09"}, ok_rest(), "none"),
    ("triage_denied_query", "triage", {"mac": "00:00:5e:00:53:07"}, ok_rest(), "none"),
    ("triage_two_selectors", "triage", {"mac": "00:00:5e:00:53:01", "ip": "192.0.2.5"}, ok_rest(), "none"),
    ("triage_no_selector", "triage", {}, ok_rest(), "none"),
    ("triage_bad_mac", "triage", {"mac": "AA:BB"}, ok_rest(), "none"),
    ("triage_bad_ip", "triage", {"ip": "999"}, ok_rest(), "none"),
    ("triage_bad_name", "triage", {"name": ""}, ok_rest(), "none"),
    ("triage_bad_history", "triage", {"mac": "00:00:5e:00:53:01", "history_limit": 0}, ok_rest(), "none"),
    ("triage_other_platform", "triage", {"platform": "arista_eos", "mac": "00:00:5e:00:53:01"}, ok_rest(), "none"),
]


def pages_fakes(world):
    def validate(limit, offset, max_bytes):
        world.log.append(["validate", limit, offset, max_bytes])
        if type(limit) is not int or limit < 1:
            raise ValueError("limit must be positive")

    def page(result, *keys, limit, offset, max_bytes):
        world.log.append(["page", list(keys), limit, offset, max_bytes])
        return {"paged": result, "keys": [list(key) for key in keys], "limit": limit, "offset": offset, "max_bytes": max_bytes}
    return SimpleNamespace(validate=validate, page=page)


def relevance_fakes():
    def relevant_contexts(row, contexts, *, require_observer=False):
        return [c for c in contexts if c["band"] == row.get("band")]

    def group_bssid(rows, full):
        return [{**row, "grouped": bool(full)} for row in rows]

    def context_status(contexts):
        return "ok" if contexts else "none"

    def observation_signal(row, name, contexts, full):
        return row.get("signal_strength", -100) - (1 if name == "interfering" else 0)

    def scoped_observation(row, name, selected):
        return {**row, "scoped": name, "contexts": len(selected)}
    return SimpleNamespace(relevant_contexts=relevant_contexts, group_bssid=group_bssid, context_status=context_status,
                           observation_signal=observation_signal, scoped_observation=scoped_observation)


class PolicyScope(Exception):
    pass


def triage_fakes(world):
    """The role's triage module, runner and reads, as far as the FortiOS branch calls them."""
    def validate_history(limit, offset):
        world.log.append(["validate_history", limit, offset])
        if type(limit) is not int or limit < 1:
            raise ValueError("history_limit invalid")

    def valid_mac(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", value) is not None

    def valid_ip(value):
        return isinstance(value, str) and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value) is not None

    def run(checked, now, mac, ip, alias, *, live, name, event_read, thresholds, neighbor_read, sample_live, enabled_queries):
        stamp = type(now()).__name__
        probes = {"checked": checked("client_list", {"mac": mac}), "live": live() if live else None,
                  "events": event_read("00:00:5e:00:53:01") if event_read else None,
                  "neighbors": neighbor_read() if neighbor_read else None,
                  "sample": sample_live() if sample_live else None}
        if mac == "00:00:5e:00:53:07":
            probes["denied"] = checked("denied", None)
        return {"ok": mac != "00:00:5e:00:53:09", "stamp": stamp, "mac": mac, "ip": ip, "alias": alias, "name": name,
                "thresholds": thresholds, "enabled": list(enabled_queries or ()), "probes": probes}

    def overview(result):
        return {"overview": result}

    def full_page(result, limit, offset):
        return {"full": result, "limit": limit, "offset": offset}
    triage = SimpleNamespace(validate_history=validate_history, valid_mac=valid_mac, valid_ip=valid_ip, run=run,
                             overview=overview, full_page=full_page)

    def read_query(query, parameters):
        world.log.append(["read_query", query, parameters])
        if query == "denied":
            raise PolicyScope()
        return {"ok": True, "query": query}

    def run_triage(auth_, fn, read, label):
        world.log.append(["run_triage", label])
        return fn(read)
    return triage, read_query, run_triage


def jsonable(value):
    return json.loads(json.dumps(value, sort_keys=True, default=lambda item: "<%s>" % type(item).__name__))


def outcome(call):
    try:
        return {"result": jsonable(call())}
    except Exception as exc:  # the scenario records every refusal, whatever its class
        return {"raised": type(exc).__name__, "message": str(exc)}


# ---- schema read -------------------------------------------------------------------------------------------

SCHEMA_SHA = "ab" * 32
STATUS_TEXT = "Version: FortiGate-80F v8.0.2\nCurrent virtual domain:root\n"
CONFIG_TEXT = "config system global\n  set hostname fg1\nend\n"


class SchemaWorld:
    """The role services of the schema read; `plan` selects the behaviour of the device."""

    def __init__(self, plan):
        self.plan = plan
        self.log = []
        self.cache = {}
        self.OutputLimit = None

    def read_from_device(self, auth_, platform, command, *, stdout_consumer=None):
        self.log.append(["device", platform, command, stdout_consumer is not None])
        step = self.plan.get(command, {})
        if "raise" in step:
            raise self.error(step["raise"])
        if stdout_consumer is not None:
            for chunk in step.get("chunks", []):
                stdout_consumer(chunk.encode())
        return step.get("rc", 0), step.get("text", "")

    def error(self, kind):
        return {"transport": lambda: SchemaTransport("transport"), "plain": lambda: RuntimeError("secret detail"),
                "limit": lambda: self.OutputLimit()}[kind]()

    def transport_cause(self, exc):
        self.log.append(["cause", type(exc).__name__])
        return "timeout" if isinstance(exc, (SchemaTransport, self.OutputLimit)) else None

    def transport_failure(self, code, auth_):
        return {"error_code": code, "error": "advice " + code}

    def cli_refused(self, platform, text):
        self.log.append(["refused?", platform])
        return "Command fail" in text

    def bounded_consumer(self, capture):
        self.log.append(["bounded"])
        return capture

    def ssh_cache_key(self, auth_, platform, query, parameters):
        return (auth_.alias, platform, query, json.dumps(parameters, sort_keys=True))

    def secret_forms(self, auth_):
        return tuple(auth_.redaction_secrets)

    def schema_page(self, text, offset, max_bytes, auth_):
        data = text.encode()
        chunk = data[offset:offset + max_bytes]
        end = offset + len(chunk)
        return {"content_sha256": "%064x" % len(data), "returned_bytes": len(chunk), "offset": offset,
                "next_offset": end if end < len(data) else None, "untrusted_device_output": chunk.decode()}

    def redact_report(self, report, auth_):
        self.log.append(["report", report["objects"] if "objects" in report else None])
        return json.dumps(report, sort_keys=True) + self.plan.get("pad", "")

    def load_continuation(self, key, auth_):
        self.log.append(["load", list(key)])
        return self.cache.get(key)

    def store_cached(self, key, rc, text, secrets):
        self.log.append(["store", list(key), rc, list(secrets)])
        self.cache[key] = (rc, text)

    def drop_cached(self, key):
        self.log.append(["drop", list(key)])
        self.cache.pop(key, None)

    def unnamed_refusal(self):
        return ValueError("snapshot unnamed")

    def expired_refusal(self):
        return ValueError("snapshot expired")

    def reader(self):
        world = self

        class Reader:
            MAX_SNAPSHOT = 40

            @staticmethod
            def binding(auth_):
                world.log.append(["binding", auth_.alias])
                if world.plan.get("binding") == "bad":
                    raise ValueError("registry cannot be verified")
                return SimpleNamespace(sha256=SCHEMA_SHA)

            @staticmethod
            def selectors(auth_, library, path, view, vdom, owners):
                world.log.append(["selectors", path, view, vdom, list(owners)])
                if view not in ("show", "get"):
                    raise ValueError("schema view must be show or get")

            @staticmethod
            def verify_status(library, text):
                world.log.append(["verify", text])
                return "root"

            @staticmethod
            def snapshot(library, text, path, view, vdom, owners, secrets=(), current_vdom=None):
                world.log.append(["snapshot", text, path, view, vdom, list(owners), list(secrets), current_vdom])
                return {"path": path, "view": view, "objects": [{"text": text}], "schema_sha256": library.sha256}
        return Reader


class SchemaTransport(Exception):
    pass


# The safety cap of the schema result (bytes) per scenario; the default of the others is 300.
SCHEMA_CAPTURE_LIMITS = {"schema_fresh_paged_store": 3000}

STATUS = "get system status"
SHOW = "show full-configuration"
SCHEMA_SCENARIOS = [
    ("schema_fresh_small", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {STATUS: {"text": STATUS_TEXT}, SHOW: {"text": CONFIG_TEXT}}, True),
    ("schema_fresh_paged_store", {"path": "system global", "view": "get", "vdom": "root", "owners": ["a"], "offset": 0, "max_bytes": 1000},
     {STATUS: {"text": STATUS_TEXT}, SHOW: {"text": CONFIG_TEXT}, "pad": " " * 1500}, True),
    ("schema_streamed_capture", {"path": "system global", "view": "show", "vdom": None, "owners": [], "offset": 0, "max_bytes": 5000},
     {STATUS: {"text": STATUS_TEXT}, SHOW: {"text": "ignored", "chunks": ["config a pw-SECRET-0002 ", "end\n"]}}, True),
    ("schema_capture_too_big", {"path": "system global", "view": "show", "vdom": None, "owners": [], "offset": 0, "max_bytes": 5000},
     {STATUS: {"text": STATUS_TEXT}, SHOW: {"text": "x", "chunks": ["0123456789" * 3, "0123456789" * 3]}}, True),
    ("schema_result_over_cap", {"path": "system global", "view": "show", "vdom": None, "owners": [], "offset": 0, "max_bytes": 5000},
     {STATUS: {"text": STATUS_TEXT}, SHOW: {"text": CONFIG_TEXT}, "pad": "y" * 400}, True),
    ("schema_no_registry", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {}, False),
    ("schema_bad_pagination", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": -1, "max_bytes": 5000},
     {}, True),
    ("schema_bad_binding", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {"binding": "bad"}, True),
    ("schema_bad_view", {"path": "system global", "view": "diff", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {}, True),
    ("schema_identity_transport", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {STATUS: {"raise": "transport"}}, True),
    ("schema_identity_local_error", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {STATUS: {"raise": "plain"}}, True),
    ("schema_identity_rc", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {STATUS: {"rc": 1, "text": "x"}}, True),
    ("schema_identity_refused", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {STATUS: {"text": "Command fail. Return code 1"}}, True),
    ("schema_snapshot_transport", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {STATUS: {"text": STATUS_TEXT}, SHOW: {"raise": "transport"}}, True),
    ("schema_snapshot_local_error", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {STATUS: {"text": STATUS_TEXT}, SHOW: {"raise": "plain"}}, True),
    ("schema_snapshot_rc", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {STATUS: {"text": STATUS_TEXT}, SHOW: {"rc": 3, "text": "x"}}, True),
    ("schema_snapshot_refused", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 0, "max_bytes": 5000},
     {STATUS: {"text": STATUS_TEXT}, SHOW: {"text": "Command fail"}}, True),
    ("schema_continue_unnamed", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 100, "max_bytes": 1000, "content_sha256": None},
     {}, True),
    ("schema_continue_unnamed_bad_hash", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 100, "max_bytes": 1000, "content_sha256": "XYZ"},
     {}, True),
    ("schema_continue_expired", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 100, "max_bytes": 1000, "content_sha256": "cd" * 32},
     {}, True),
    ("schema_continue_cached_last_page", {"path": "system global", "view": "show", "vdom": None, "owners": None, "offset": 10, "max_bytes": 5000, "content_sha256": "cd" * 32,
                                          "preload": "cached"},
     {}, True),
]


def schema_cache_key_for(world, auth_, arguments):
    return world.ssh_cache_key(auth_, "fortinet", "schema_read", {
        "path": arguments["path"], "view": arguments["view"], "vdom": json.dumps(arguments["vdom"]),
        "owners": json.dumps([] if arguments["owners"] is None else arguments["owners"]), "schema": SCHEMA_SHA})
