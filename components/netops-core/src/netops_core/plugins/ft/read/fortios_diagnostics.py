from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
import ipaddress
import re
import threading

from netops_core.api import UnsupportedPlatform


SPEEDTEST = "speedtest"
SPEEDTEST_SECONDS = 3
SPEEDTEST_KBPS = 1000
SPEEDTEST_SHOW = "diagnose traffictest show"
RECIPES = frozenset({"ping", "traceroute", "sniffer", "sessions", "flow", "logs", SPEEDTEST})
# Tested identities: these lists name the (model, version, build) each part of the
# recipes was tested on. They are not gates: on another identity the recipe runs and firmware_support() reports it
# as untested with a warning. Only the range syntax of a filter differs by version (filter_range_repeats).
IDENTITIES = frozenset({
    ("FortiGate-VM64", "8.0.2", "0251"),
    ("FortiGate-VM64-KVM", "7.6.7", "3704"),
    ("FortiGate-VM64-KVM", "8.0.0", "0167"),
    ("FortiGate-80F", "8.0.2", "0251"),
})
TUPLE_IDENTITIES = frozenset({
    ("FortiGate-VM64", "8.0.2", "0251"),
    ("FortiGate-60F", "7.6.8", "3744"),
    ("FortiGate-80F", "8.0.2", "0251"),
})
# The 60F 7.6.8 needs a single filter value as a range `value value`; the 80F 8.0.2 does not (probe 2026-11-09).
RANGE_TUPLE_IDENTITIES = frozenset({("FortiGate-60F", "7.6.8", "3744")})
# IP prefix operands: tested with the 60F range grammar and the 80F probe of 2026-11-09.
PREFIX_RANGE_IDENTITIES = RANGE_TUPLE_IDENTITIES | frozenset({("FortiGate-80F", "8.0.2", "0251")})
TIMESTAMP_IDENTITIES = frozenset({
    ("FortiGate-VM64", "8.0.2", "0251"),
    ("FortiGate-60F", "7.6.8", "3744"),
    ("FortiGate-80F", "8.0.2", "0251"),
})
# firewall health: measured on the lab FortiGate-60F 7.6.8 b3744 on 2026-11-17 (verification) with a
# read-only account. Tested parts like the lists above, not gates: elsewhere they run with an untested warning.
G09_IDENTITIES = frozenset({("FortiGate-60F", "7.6.8", "3744")})
# Recipes measured without a tuple on identities outside IDENTITIES. On the 60F 7.6.8 `execute log display`
# advances the session's log filter (start-line, an empty Filter line); a new session shows the filter as before,
# so the logs recipe verifies it through its reconnect, as built.
RECIPE_IDENTITIES = {"ping": G09_IDENTITIES, "traceroute": G09_IDENTITIES, "logs": G09_IDENTITIES,
                     "sessions": G09_IDENTITIES, SPEEDTEST: G09_IDENTITIES}
# ping and traceroute: an IPv6 target (ping6 / tracert6), a DNS name target and an explicit IPv4 source address.
PROBE_RECIPES = frozenset({"ping", "traceroute"})
IPV6_TARGET_IDENTITIES = G09_IDENTITIES
NAME_TARGET_IDENTITIES = G09_IDENTITIES
SOURCE_IDENTITIES = G09_IDENTITIES
# firewall resources: measured on the lab FortiGate-60F 7.6.8 b3744 on 2026-11-17 (verification) with a read-only
# account: a log category with subtype/srcip/action fields, a session filter by source, destination port or policy,
# and sniffer filters by host, port and ARP, also on the interface any. Tested parts, not gates, as above.
G10_IDENTITIES = frozenset({("FortiGate-60F", "7.6.8", "3744")})
# `execute log filter category <name>` and `execute log filter field <name> <value>`. Measured on the 60F: the
# filter lives in the SSH session only (a parallel and a later session read the filter as before), a new category
# drops the fields set before it, and view-lines takes 5-1000. verification: `field subtype sdwan` and `field policyid
# <n>` (traffic) shown as `( subtype "sdwan" )` and `( policyid "5" )`, measured on the same 60F.
LOG_CATEGORIES = ("traffic", "event", "utm-virus", "utm-webfilter", "utm-ips")
LOG_SUBTYPES = {"event": ("system", "vpn", "ha", "router", "user", "sdwan")}
LOG_ACTIONS = {"traffic": ("deny",)}
LOG_POLICY_CATEGORIES = ("traffic",)
LOG_TERM = re.compile(r'\( ([a-z]+) "([^"\\]*)" \)')
LOG_SEARCHED = re.compile(r"(?m)^(\d{1,3}(?:\.\d)?)% of logs has been searched\.[ \t\r]*$")
# Sniffer filters besides `host <address> and icmp` and the TCP/UDP tuple; printed with verbosity 4 (the
# interface name in every line, needed on the interface any).
SNIFFER_FILTERS = ("icmp", "host", "port", "arp")
SNIFFER_ANY = "any"
REFUSAL = re.compile(r"(?mi)^(?:Command fail\.|command parse error|Unknown action|Permission denied)")
SESSION_FIELDS = frozenset({
    "vd", "sintf", "dintf", "proto", "proto-state", "source ip", "NAT'd source ip",
    "dest ip", "source port", "NAT'd source port", "dest port", "policy id",
    "expire", "duration", "state1", "state2",
})
FLOW_FIELDS = frozenset({"vf", "proto", "Host addr", "Host saddr", "Host daddr", "port", "sport", "dport"})
VDOM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,30}")
VDOM_MODES = {"Virtual domain configuration: disable": "disable",
              "Virtual domain configuration: multiple": "multiple"}


ADC_RECIPES = {"ping": "execute ping ", "traceroute": "execute traceroute ", "nslookup": "execute nslookup name ",
               "http_probe": "execute curl ", "health_check_verify": "execute health-check-verify health-check "}
ADC_TARGETS = {"nslookup": "diagnostic_names", "http_probe": "diagnostic_http_endpoints"}
ADC_HOST_EGRESS = {"ping": "require_icmp", "nslookup": "require_dns"}
ADC_PING_PACKETS = 5
ADC_PING_OPTIONS = "execute ping-option "
LOG_FILTER_FIELDS = frozenset({
    "category", "device", "start-line", "view-lines", "max-checklines", "HA member",
    "log search mode", "pre-fetch-pages", "Oftp search string",
})


class ScopeRefused(ValueError):
    pass


class SourceNotLocal(ValueError):
    """An enrolled probe source is absent from the FortiGate's local addresses."""


class OptionRefused(ValueError):
    pass


REFUSABLE_OPTIONS = {
    "interface": "be bound to the enrolled interface",
    "device": "be bound to the enrolled interface",
    "source": "use the automatic source address",
    "source6": "use the automatic source address",
}


class RestoreUnverified(ValueError):
    def __init__(self, message, *, speedtest_previous=None):
        super().__init__(message)
        self.speedtest_previous = speedtest_previous


class PermissionRefused(ValueError):
    pass


DIAGNOSE_REFUSED = ("the account profile has no diagnose commands in this VDOM (FortiOS answered 'Unknown action 0', "
                    "as a read-only profile does); the sessions recipe needs an account whose profile permits diagnose")


def leave_vdom(shell):
    """Leave the VDOM context entered by enter_vdom; the session closes next, so a failure is not an answer."""
    try:
        shell.navigate("end")
    except Exception:
        pass


def _diagnose(shell, command, context):
    """A diagnose step; in a verified VDOM context `Unknown action 0` is the profile's refusal (measured)."""
    try:
        return shell.command(command)
    except StepRefused as refusal:
        if context is not None and refusal.output.strip() == "Unknown action 0":
            raise PermissionRefused(DIAGNOSE_REFUSED) from None
        raise


class StepRefused(ValueError):
    def __init__(self, output):
        super().__init__("the device refused a diagnostic step")
        self.output = output


# A version record that is safe to compare and to show (ASCII digits, bounded): every model and build may run
# since startup, so a malformed or oversized record is refused as an unreadable identity instead.
_WELL_FORMED = (re.compile(r"[A-Za-z0-9_.+-]{1,64}"), re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}"),
                re.compile(r"[0-9]{4,6}"))


def well_formed(identity):
    return (isinstance(identity, tuple) and len(identity) == 3 and all(isinstance(part, str) for part in identity)
            and all(pattern.fullmatch(part) for pattern, part in zip(_WELL_FORMED, identity)))


def session_partial(recipe, source_address=None, source_port=None, destination_port=None, protocol=None,
                    policy_id=None, any_source_port=False):
    """A sessions filter without the whole tuple: source address, destination port and/or policy, no protocol
    or source port (`diagnose sys session filter src|dport|policy`)."""
    return (recipe == "sessions" and source_port is None and protocol is None and not any_source_port
            and any(value is not None for value in (source_address, destination_port, policy_id)))


def filter_part(recipe, interface, *, log_category=None, partial=False, sniffer_filter=None, policy_id=None):
    """The firewall resources part a run uses, as firmware_support names it, or None."""
    if recipe == "logs" and log_category is not None:
        return "a log category filter"
    if partial or (recipe == "sessions" and policy_id is not None):
        return "a session filter by source, destination port or policy"
    if recipe == "sniffer" and (sniffer_filter not in (None, "icmp") or interface == SNIFFER_ANY):
        return "a host, port or ARP sniffer filter or the interface any"
    return None


def sniffer_selector(address, sniffer_filter, destination_port=None, protocol=None):
    """The sniffer expression of a host, port or ARP filter (measured on the 60F 7.6.8)."""
    parts = ["arp"] if sniffer_filter == "arp" else []
    if address:
        parts.append("host " + address)
    if sniffer_filter == "port":
        parts.append({6: "tcp ", 17: "udp "}.get(protocol, "") + "port " + str(destination_port))
    return " and ".join(parts)


def filter_range_repeats(identity):
    """The syntax variant of a single value in a session or flow filter tuple, chosen by the major version.

    Measured: the 60F 7.6.8 b3744 takes a single address or port as the range `value value`, the 80F 8.0.2 b0251
    takes `value`. FortiOS 7.x and older use the 7.6.8 form, 8.x and newer the 8.0.2 form; a refused form is still
    caught as a device refusal (REFUSAL) and the filter is cleared as before.
    """
    if identity in RANGE_TUPLE_IDENTITIES:
        return True
    major = identity[1].split(".", 1)[0]
    return major.isdigit() and int(major) < 8


def _unicast_ipv4(address, message="a canonical unicast IPv4 address is required"):
    if not isinstance(address, str):
        raise ValueError(message)
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError(message) from None
    if str(ip) != address or ip.is_multicast or ip.is_unspecified or int(ip) == 4294967295:
        raise ValueError(message)


def probe_source(shell, source_address):
    """An explicit source of ping or traceroute must be an address of this FortiGate: measured on the 60F
    7.6.8, a foreign IPv4 source is accepted by ping-options and the ping then only reports 100% packet loss."""
    listing = shell.command("diagnose ip address list")
    if not re.search(r"(?m)^IP=" + re.escape(source_address) + r"->", listing):
        raise SourceNotLocal("the source address is not an address of this FortiGate (diagnose ip address list)")


def filter_operand(value):
    """The operand of a FortiOS session or flow filter: an address, or `first last` for a prefix."""
    if "/" not in value:
        return value
    network = ipaddress.IPv4Network(value)
    return str(network.network_address) + " " + str(network.broadcast_address)


def validate_filters(recipe, *, log_category=None, log_subtype=None, log_action=None, policy_id=None,
                     sniffer_filter=None):
    """The firewall resources filter arguments: each applies to one recipe and takes only the measured values."""
    if recipe != "logs" and any(value is not None for value in (log_category, log_subtype, log_action)):
        raise ValueError("log_category, log_subtype and log_action apply to the logs recipe only")
    if log_category is not None and log_category not in LOG_CATEGORIES:
        raise ValueError("log_category is one of " + ", ".join(LOG_CATEGORIES))
    if log_subtype is not None and log_subtype not in LOG_SUBTYPES.get(log_category, ()):
        raise ValueError("log_subtype is system, vpn, ha, router, user or sdwan and needs log_category event")
    if log_action is not None and log_action not in LOG_ACTIONS.get(log_category, ()):
        raise ValueError("log_action is deny and needs log_category traffic")
    if policy_id is not None and ((recipe != "sessions" and (recipe != "logs"
                                                              or log_category not in LOG_POLICY_CATEGORIES))
                                  or type(policy_id) is not int or not 1 <= policy_id <= 4294967294):
        raise ValueError("policy_id is a firewall policy number 1-4294967294 and applies to the sessions recipe and to "
                         "the logs recipe with log_category traffic only")
    if sniffer_filter is not None and (recipe != "sniffer" or sniffer_filter not in SNIFFER_FILTERS):
        raise ValueError("sniffer_filter is icmp, host, port or arp and applies to the sniffer recipe only")


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("destination_port is a whole number 1-65535")


def fields(text):
    result = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = (part.strip() for part in line.split(":", 1))
        if key in result:
            raise ValueError("ambiguous diagnostic state")
        result[key] = value
    return result


def empty_filter(text, recipe):
    state = fields(text)
    if recipe == "sessions":
        if state.pop("session filter", None) != "":
            raise ValueError("an existing session filter cannot be replaced")
        extra = state.pop("ngfw id", "any")
        expected = SESSION_FIELDS
    else:
        extra = "any"
        expected = FLOW_FIELDS
    if set(state) != expected or extra != "any" or any(value != "any" for value in state.values()):
        raise ValueError("an existing diagnostic filter cannot be replaced")


SESSION_PATTERNS = (
    ("proto", r"\Asession info: proto=(\d+) "),
    ("proto_state", r"\A[^\n]* proto_state=(\d+) "),
    ("duration", r"\A[^\n]* duration=(\d+) "),
    ("expire", r"\A[^\n]* expire=(\d+) "),
    ("policy_id", r"(?m)^misc=\S+ policy_id=(\d+) "),
    ("dev", r"(?m)^orgin->sink: [^\n]* dev=(\d+->\d+/\d+->\d+) "),
    ("statistic", r"(?m)^statistic\(bytes/packets/allow_err\): (org=\d+/\d+/\d+ reply=\d+/\d+/\d+) "),
)
# hook=pre|post: a forwarded session; hook=out|in: a local session of the FortiGate itself, e.g. its own ping
# (measured on the 60F 7.6.8: "hook=out dir=org", "hook=in dir=reply"). Any other shape stays incomplete.
SESSION_HOOK = re.compile(r"(?m)^(hook=(?:pre|post|out|in) dir=(org|reply) act=(?:noop|snat|dnat) "
                          r"\d{1,3}(?:\.\d{1,3}){3}:\d+->\d{1,3}(?:\.\d{1,3}){3}:\d+"
                          r"\(\d{1,3}(?:\.\d{1,3}){3}:\d+\))[ \t]*$")
SESSION_TOTAL = re.compile(r"(?m)^total session:? (\d+)[ \t]*$")


def session_projection(text, count):
    blocks = re.split(r"(?m)^(?=session info:)", text)[1:]
    lines = []
    complete = True
    for block in blocks[:count]:
        values = {}
        missing = []
        for name, pattern in SESSION_PATTERNS:
            match = re.search(pattern, block)
            if match:
                values[name] = match.group(1)
            else:
                missing.append(name)
        head = ["session"] + [name + "=" + values[name] for name in
                              ("proto", "proto_state", "duration", "expire", "policy_id", "dev") if name in values]
        if "statistic" in values:
            head.append(values["statistic"])
        hooks = SESSION_HOOK.findall(block)
        if not any(direction == "org" for _, direction in hooks):
            missing.append("hook")
        lines.append(" ".join(head))
        lines.extend(line for line, _ in hooks)
        if missing:
            complete = False
            lines.append("incomplete=" + ",".join(missing))
    total = SESSION_TOTAL.search(blocks[-1] if blocks else text)
    if total:
        lines.append("total session: " + total.group(1))
    else:
        complete = False
        lines.append("incomplete=total")
    return "".join(line + "\n" for line in lines), complete, max(len(blocks) - count, 0)


def log_filter(text):
    state = fields(text)
    if set(state) != LOG_FILTER_FIELDS or not state["view-lines"].isdigit():
        raise ValueError("the current log filter is not a measured state")


LOG_FOUND = re.compile(r"(?m)^(\d+) logs found\.[ \t\r]*$")
LOG_RETURNED = re.compile(r"(?m)^(\d+) logs returned\.[ \t\r]*$")
LOG_TIME = re.compile(r"(?:^|\s)date=(\S+) time=(\S+)")


LOG_STAMP = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")


def valid_log_stamp(value):
    if not isinstance(value, str) or not LOG_STAMP.fullmatch(value):
        return False
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return False
    return parsed.strftime("%Y-%m-%d %H:%M:%S") == value


def log_window(recipe, since, until):
    if since is None and until is None:
        return None
    stamps = [value for value in (since, until) if value is not None]
    if recipe != "logs" or any(not valid_log_stamp(value) for value in stamps):
        raise ValueError("a log time window needs the logs recipe and a valid YYYY-MM-DD HH:MM:SS timestamp")
    if len(stamps) == 2 and since > until:
        raise ValueError("the log time window is reversed")
    return since, until


def log_read(output, baseline, address, count, window=None, timed_out=False):
    state = fields(baseline)
    result = {"state": "ok", "filter": state, "found": None, "returned": None, "loaded": None,
              "matched": None, "truncated": False, "time_range": None, "searched_percent": None, "output": ""}
    if REFUSAL.search(output):
        result["state"] = "device_refused"
        return result
    if timed_out:
        result["state"] = "incomplete"
        return result
    found, returned = LOG_FOUND.search(output), LOG_RETURNED.search(output)
    if not found or not returned:
        result["state"] = "unsupported"
        return result
    result["found"], result["loaded"] = int(found.group(1)), int(returned.group(1))
    searched = LOG_SEARCHED.search(output)
    if searched:
        # Measured on the 60F 7.6.8 (on-demand search): the device reports how much of the log it has searched so
        # far; "found" counts only that part, and no line means the whole log was searched.
        result["searched_percent"] = float(searched.group(1))
    records = re.split(r"(?m)^(?=\d+: )", output)[1:]
    if result["loaded"] > result["found"]:
        result["state"] = "incomplete"
        return result
    if result["found"] == 0 and result["loaded"] == 0 and not records:
        # An empty answer of a partial search is not an empty log (measured: 0 found at 30-65 % searched).
        partial = result["searched_percent"] is not None
        result.update(state="incomplete" if partial else "empty", truncated=partial, returned=0, matched=0)
        return result
    record_stamps = [LOG_TIME.search(record) for record in records]
    stamps = [" ".join(match.groups()) for match in record_stamps if match]
    if len(records) != result["loaded"] or len(stamps) != len(records) or any(
        not valid_log_stamp(stamp) for stamp in stamps
    ):
        result["state"] = "incomplete"
        return result
    stamps.sort()
    if stamps:
        result["time_range"] = [stamps[0], stamps[-1]]
    mark = re.compile(r"(?:^|\s)(?:srcip|dstip)=" + re.escape(address) + r"(?=\s|$)" if address else r"")
    since, until = window or (None, None)

    def inside(record):
        found = LOG_TIME.search(record)
        stamp = " ".join(found.groups()) if found else ""
        return (since is None or stamp >= since) and (until is None or "" < stamp <= until)

    matched = [record for record in records if mark.search(record) and inside(record)]
    kept = matched[:min(count, int(state["view-lines"]))]
    result.update(matched=len(matched), returned=len(kept), truncated=len(kept) < len(matched),
                  output="".join(kept))
    if not matched and result["searched_percent"] is not None:
        # The loaded records of a partial search all fell outside the time window or the
        # address; the part of the log the device has not searched may hold matching records, so this is no empty
        # answer.
        result.update(state="incomplete", truncated=True)
    return result


def flow_filter(address, source_address=None, source_port=None, destination_port=None, protocol=None):
    if source_address is None:
        return "addr " + filter_operand(address) + " proto 1"
    return ("saddr " + filter_operand(source_address) + " sport " + str(source_port) + " daddr " + filter_operand(address) +
            " dport " + str(destination_port) + " proto " + str(protocol))


FLOW_TRACE_LINE = re.compile(
    r'(?m)^(?:[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} )?'
    r'id=\d+ trace_id=(\d+) (?:func=\S+ (?:line=\d+ )?)?msg="'
)


def flow_trace(output):
    traced = FLOW_TRACE_LINE.findall(output)
    return len(set(traced)), len(traced)


def _bounded(shell, command, timeout, grace=3):
    fired = threading.Event()
    def interrupt():
        fired.set()
        try:
            shell.interrupt()
        except Exception:
            pass
    timer = threading.Timer(timeout, interrupt)
    timer.daemon = True
    timer.start()
    try:
        return (shell.listen(timeout + grace) if command is None else shell.command(command, timeout + grace)), fired.is_set()
    finally:
        timer.cancel()
        timer.join()


def _restore(shell, cleanup, display, baseline, recipe):
    errors = []
    for command in cleanup:
        try:
            shell.command(command)
        except Exception:
            errors.append(command)
    if display is not None and baseline is not None:
        try:
            if shell.command(display) != baseline:
                errors.append("state verification")
        except Exception:
            errors.append("state verification")
    if recipe == "flow" and "diagnose debug disable" in cleanup:
        try:
            if not re.search(r"(?mi)^debug output:[ \t]*disable[ \t]*$", shell.command("diagnose debug info")):
                errors.append("debug verification")
        except Exception:
            errors.append("debug verification")
    return not errors


def _log_filter_steps(address, count, log_category, log_subtype, log_action, policy_id=None):
    """The session-scoped log filter steps and the field terms the device must then show in `Filter:`."""
    terms = [(name, value) for name, value in (("subtype", log_subtype), ("srcip", address or None),
                                                ("action", log_action),
                                                ("policyid", None if policy_id is None else str(policy_id)))
             if value is not None]
    steps = (["execute log filter category " + log_category]
             + ["execute log filter field " + name + " " + value for name, value in terms]
             + ["execute log filter view-lines " + str(max(5, count))])
    return steps, terms


def applied_log_filter(text, log_category, terms, view_lines):
    """The dump after the filter steps must show exactly the requested category, view-lines and field terms."""
    state = fields(text)
    shown = state.pop("Filter", "")
    if (set(state) != LOG_FILTER_FIELDS or state["category"] != log_category
            or state["view-lines"] != str(view_lines) or state["start-line"] != "1"
            or sorted(LOG_TERM.findall(shown)) != sorted(terms)
            or LOG_TERM.sub("", shown).replace("AND", "").strip()):
        raise ValueError("the device did not show the requested log filter")


def applied_session_filter(text, expected):
    """The session filter after the steps shows each requested value (`a-a` or `a`, a prefix `first-last`)
    and nothing else."""
    state = fields(text)
    state.pop("session filter", None)
    state.pop("ngfw id", None)
    for label, value in expected.items():
        if state.pop(label, None) not in (value, value.replace(" ", "-"), value + "-" + value):
            raise ValueError("the device did not show the requested session filter")
    if any(value != "any" for value in state.values()):
        raise ValueError("the device did not show the requested session filter")


_IPERF_SUMMARY = re.compile(
    r"\[\s*([0-9]{1,3})\]\s+0\.00-([0-9]{1,2}\.[0-9]{2})\s+sec\s+"
    r"[0-9]{1,8}(?:\.[0-9]{1,4})? [KMG]?Bytes\s+([0-9]{1,8}(?:\.[0-9]{1,4})?) ([KMG]?)bits/sec"
    r"(?:\s+[0-9]{1,9})?\s+(sender|receiver)"
)
_IPERF_BIT_MULTIPLIERS = {"": 1, "K": 1000, "M": 1000000, "G": 1000000000}


def speedtest_result(text, address, source, port):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    connected = (rf"\[\s*([0-9]{{1,3}})\] local {re.escape(source)} port [0-9]{{1,5}} "
                 rf"connected to {re.escape(address)} port {port}")
    streams = [match[1] for line in lines if (match := re.fullmatch(connected, " ".join(line.split())))]
    if len(streams) != 1 or lines[-1] != "iperf Done.":
        return None
    summary = {}
    for line in lines:
        match = _IPERF_SUMMARY.fullmatch(line)
        if match is None:
            continue
        stream, seconds, rate, unit, role = match.groups()
        if stream != streams[0] or role in summary or not 2.9 <= float(seconds) < 4:
            return None
        summary[role] = {"seconds": float(seconds), "bits_per_second": round(float(rate) * _IPERF_BIT_MULTIPLIERS[unit])}
    return summary if set(summary) == {"sender", "receiver"} else None


def adc_authorize(auth, recipe, address, health_check=None, *, interface="", source_address=None):
    auth.require_ssh_query("fortiadc", "system_status")
    grants = [("diagnostic_recipes", recipe), (ADC_TARGETS.get(recipe, "addresses"), address)]
    if recipe == "health_check_verify":
        grants.append(("adc_health_checks", health_check))
    if interface:
        grants.append(("interfaces", interface))
    if source_address is not None:
        grants.append(("addresses", source_address))
    for name, value in grants:
        if value not in auth.read_inventory.get(name, ()):
            raise ValueError("diagnostic scope is not enrolled for this target")
    if recipe in ADC_HOST_EGRESS:
        getattr(auth, ADC_HOST_EGRESS[recipe])()


def _adc_source_ping(shell, command, source, timeout):
    display = ADC_PING_OPTIONS + "view-settings"
    baseline = shell.command(display)
    previous = fields(baseline).get("Source Address")
    if not baseline.lstrip().startswith("Ping Options:") or previous is None:
        raise OptionRefused("the FortiADC ping source could not be verified")
    if previous != "auto":
        _unicast_ipv4(previous, "the FortiADC ping source could not be verified")
    if previous == source:
        return _bounded(shell, command, timeout, 5)
    try:
        shell.command(ADC_PING_OPTIONS + "source " + source)
        if fields(shell.command(display)).get("Source Address") != source:
            raise OptionRefused("the appliance did not apply the requested ping source")
        return _bounded(shell, command, timeout, 5)
    finally:
        try:
            verified = shell.command(display) == baseline
        except Exception:
            verified = False
        if not verified and not _restore(shell, (ADC_PING_OPTIONS + "source " + previous,), display, baseline, "ping"):
            raise RestoreUnverified("FortiADC ping options could not be verified before closing the session")


@dataclass(frozen=True, slots=True, kw_only=True)
class Diagnostics:
    """Bind the host's read policy and Fortinet parsers once, without global state."""
    context_index: Callable
    VdomRefused: type[Exception]
    sessions_in_vdom: Callable
    version_record: Callable
    VersionRecordError: type[Exception]
    fortios_products: tuple[str, ...]
    CURRENT_VDOM: re.Pattern[str]
    tested_support: Callable
    parse_interfaces: Callable
    canonical_interface: Callable
    canonical_prefix: Callable
    validate_inventory_item: Callable
    validate_slot: Callable
    enrolled_lookup: Callable
    route_lookup: Callable
    Unparsed: type[Exception]
    verify_identity: Callable
    CLI_REFUSAL: re.Pattern[str]
    interface_ipv4_addresses: Callable
    diagnose_refused: Callable

    def enter_vdom(self, shell, vdom):
        """Enter `config vdom` / `edit <vdom>` and answer the index of its verified `current vf=<vdom>:<index>` marker.

        Measured on the 60F 7.6.8: in multi-VDOM a global administrator's session reads no per-VDOM data outside
        this context, and `diagnose sys session list` inside it still lists every VDOM unless filtered by `vd`.
        """
        try:
            shell.navigate("config vdom")
            return self.context_index(shell.navigate("edit " + vdom), vdom)
        except (ValueError, self.VdomRefused):
            raise ScopeRefused("the session could not enter the verified context of the requested VDOM") from None

    def firmware_support(self, identity, recipe, *, tuple_given=False, prefix_given=False, timestamped=False, address=None,
                         source_given=False, filter_part=None):
        """firmware_support (netops_core.tested) of one recipe run: tested only when every part it uses was tested on
        this identity (the tuple, a prefix operand, timestamped flow trace lines, an IPv6 or DNS name target, an explicit
        source address, a firewall resources filter named by filter_part); never a refusal."""
        if recipe == SPEEDTEST:
            tested = RECIPE_IDENTITIES[SPEEDTEST]
        elif filter_part is not None:
            tested = G10_IDENTITIES
        else:
            tested = TUPLE_IDENTITIES if tuple_given else IDENTITIES | RECIPE_IDENTITIES.get(recipe, frozenset())
        target = self.probe_target(address) if recipe in PROBE_RECIPES and address is not None else 4
        if prefix_given:
            tested = tested & PREFIX_RANGE_IDENTITIES
        if timestamped:
            tested = tested & TIMESTAMP_IDENTITIES
        if target == 6:
            tested = tested & IPV6_TARGET_IDENTITIES
        if target == "name":
            tested = tested & NAME_TARGET_IDENTITIES
        if source_given:
            tested = tested & SOURCE_IDENTITIES
        parts = [part for part, used in (("a TCP or UDP tuple", tuple_given), ("a prefix filter", prefix_given),
                                        ("console timestamps", timestamped), ("an IPv6 target", target == 6),
                                        ("a DNS name target", target == "name"),
                                        ("an explicit source address", source_given),
                                        (filter_part, filter_part is not None)) if used]
        function = "fortios_diagnostics " + recipe + (" with " + " and ".join(parts) if parts else "")
        return self.fortios_support(identity, tested, function)

    def fortios_support(self, identity, tested, function):
        """firmware_support of a FortiOS (model, version, build) against tested identities of the same shape."""

        def shown(item):
            return item[1] + " build" + item[2]

        return self.tested_support("FortiOS", shown(identity), sorted((item[0], shown(item)) for item in tested),
                                       model=identity[0], function=function)

    def status_identity(self, text):
        if (not isinstance(text, str) or len(text.encode("utf-8")) > 65536 or
                any(ord(c) < 32 and c not in "\n\r\t" for c in text) or "\ufffd" in text):
            raise ValueError("the diagnostic identity response is invalid")
        try:
            identity = self.version_record(text)
        except self.VersionRecordError:
            raise ValueError("one exact diagnostic identity is required") from None
        if not well_formed(identity):
            raise ValueError("one exact diagnostic identity is required")
        if not identity[0].startswith(self.fortios_products):
            raise UnsupportedPlatform("config_platform_not_supported: the target is not a FortiOS product")
        versions = [line for line in text.splitlines()
                    if line.lstrip().casefold().startswith("version:")]
        domains = [value.strip() for value in self.CURRENT_VDOM.findall(text)]
        if len(versions) != 1:
            raise ValueError("one exact diagnostic identity is required")
        if len(domains) != 1 or not VDOM_NAME.fullmatch(domains[0]):
            raise UnsupportedPlatform("config_platform_not_supported: one verified current VDOM required")
        markers = [line for line in text.splitlines()
                   if " ".join(line.split()).casefold().startswith("virtual domain configuration")]
        if len(markers) != 1 or markers[0] not in VDOM_MODES:
            raise UnsupportedPlatform("config_platform_not_supported: verified VDOM mode required")
        mode = VDOM_MODES[markers[0]]
        if mode == "disable" and domains != ["root"]:
            raise UnsupportedPlatform("config_platform_not_supported: verified root VDOM required")
        return identity, domains[0], mode

    def probe_target(self, address):
        """The kind of a ping or traceroute target: 4 for a canonical unicast IPv4 address, 6 for a
        canonical unicast IPv6 address (execute ping6 / tracert6), "name" for a lower-case DNS name that FortiOS resolves
        itself (execute ping / traceroute <name>, IPv4)."""
        if isinstance(address, str) and ":" in address:
            try:
                ip = ipaddress.IPv6Address(address)
            except ValueError:
                raise ValueError("a canonical unicast IPv6 address is required") from None
            if str(ip) != address or ip.is_multicast or ip.is_unspecified:
                raise ValueError("a canonical unicast IPv6 address is required")
            return 6
        try:
            if isinstance(address, str) and self.validate_inventory_item("diagnostic_names", address) == address:
                return "name"
        except ValueError:
            pass
        _unicast_ipv4(address, "a canonical unicast IPv4 or IPv6 address or a DNS name is required")
        return 4

    def _filter_network(self, value, recipe):
        """The network of a canonical IPv4 prefix with unicast ends; only the sessions and flow filters take one."""
        if recipe not in ("sessions", "flow"):
            raise ValueError("a canonical unicast IPv4 address is required")
        try:
            network = self.canonical_prefix(value, 4)
        except ValueError:
            raise ValueError("a canonical unicast IPv4 prefix is required") from None
        for end in (network.network_address, network.broadcast_address):
            if end.is_multicast or end.is_unspecified or int(end) == 4294967295:
                raise ValueError("a canonical unicast IPv4 prefix is required")
        return network

    def validate_speedtest(self, address, interface, source, port, count, timeout, max_bytes):
        _unicast_ipv4(address)
        _unicast_ipv4(source, "speedtest requires a local IPv4 source address")
        if (address == source or any(ipaddress.IPv4Address(value).is_loopback for value in (address, source))
                or not isinstance(interface, str) or self.canonical_interface(interface) is None):
            raise ValueError("speedtest requires distinct non-loopback IPv4 addresses and one concrete interface")
        _port(port)
        if (type(count) is not int or count != SPEEDTEST_SECONDS or type(timeout) is not int or not 5 <= timeout <= 10
                or type(max_bytes) is not int or not 1000 <= max_bytes <= 16000):
            raise ValueError("speedtest requires count 3, timeout from 5 to 10 seconds, and max_bytes from 1000 to 16000")

    def validate(self, recipe, address, interface, count, timeout, max_bytes, vdom=None, *,
                 source_address=None, source_port=None, destination_port=None, protocol=None,
                 any_source_port=False, log_category=None, log_subtype=None, log_action=None, policy_id=None,
                 sniffer_filter=None, real_server=None):
        if real_server is not None:
            raise ValueError("real_server applies only to FortiADC session_list and persistence_list")
        if not isinstance(recipe, str) or recipe not in RECIPES:
            raise ValueError("unknown diagnostic recipe")
        validate_filters(recipe, log_category=log_category, log_subtype=log_subtype, log_action=log_action,
                         policy_id=policy_id, sniffer_filter=sniffer_filter)
        if recipe == SPEEDTEST:
            if any(value is not None for value in (vdom, source_port, protocol)) or any_source_port:
                raise ValueError("speedtest accepts a source address and destination port in single-VDOM mode")
            return self.validate_speedtest(address, interface, source_address, destination_port, count, timeout, max_bytes)
        partial = session_partial(recipe, source_address, source_port, destination_port, protocol, policy_id,
                                  any_source_port)
        # firewall resources: an empty address means no address filter: logs of a category, sessions of a source, a sniffer port or ARP.
        open_address = address == "" and ((recipe == "logs" and log_category is not None)
                                          or (partial and source_address is not None)
                                          or (recipe == "sniffer" and sniffer_filter in ("port", "arp")))
        if open_address:
            pass
        elif recipe in PROBE_RECIPES:
            target = self.probe_target(address)
        elif isinstance(address, str) and "/" in address:
            self._filter_network(address, recipe)
        else:
            _unicast_ipv4(address)
        if interface == SNIFFER_ANY and recipe == "sniffer":
            # The interface any must be enrolled like an interface (authorize) and is scoped by an enrolled host
            # too; only ARP (no IP payload, the measured `any "arp"`) may run there without a host.
            if open_address and sniffer_filter != "arp":
                raise ValueError("the sniffer on the interface any needs an enrolled host address, except for arp")
        elif not isinstance(interface, str) or self.canonical_interface(interface) is None:
            raise ValueError("a concrete FortiOS interface is required")
        if vdom is not None and (not isinstance(vdom, str) or not VDOM_NAME.fullmatch(vdom)):
            raise ValueError("a valid VDOM name is required")
        tuple_values = (source_address, source_port, destination_port, protocol)
        if any_source_port and (recipe != "sessions" or source_port is not None or any(
                value is None for value in (source_address, destination_port, protocol))):
            raise ValueError("only the sessions recipe can leave the source port open, with the rest of the tuple")
        if recipe in PROBE_RECIPES and source_address is not None and all(
                value is None for value in tuple_values[1:]) and not any_source_port:
            # Ping and traceroute from an explicit IPv4 source address of this FortiGate (wan-watch).
            if target == 6:
                raise ValueError("an explicit source address applies to an IPv4 or DNS name target only")
            _unicast_ipv4(source_address, "a canonical unicast IPv4 source address is required")
        elif partial:
            # Sessions of a source address (client), a destination port and/or a policy, any protocol.
            if source_address is not None:
                if "/" in source_address:
                    self._filter_network(source_address, recipe)
                else:
                    _unicast_ipv4(source_address, "a canonical unicast IPv4 source address is required")
            if destination_port is not None:
                _port(destination_port)
            if address == "" and source_address is None:
                raise ValueError("a sessions filter needs an address or a source_address")
        elif recipe == "sniffer" and sniffer_filter not in (None, "icmp"):
            # Host, port (optionally TCP or UDP) or ARP; no source address or source port.
            if source_address is not None or source_port is not None or any_source_port:
                raise ValueError("a host, port or ARP sniffer filter takes no source address or source port")
            if sniffer_filter == "port":
                _port(destination_port)
                if protocol is not None and protocol not in (6, 17):
                    raise ValueError("protocol of a sniffer port filter is 6 (TCP) or 17 (UDP)")
            elif destination_port is not None or protocol is not None:
                raise ValueError("destination_port and protocol apply to the sniffer port filter only")
        elif any(value is not None for value in tuple_values):
            if sniffer_filter is not None:
                raise ValueError("sniffer_filter icmp takes no TCP or UDP tuple")
            if recipe not in ("sessions", "sniffer", "flow") or any(
                    value is None for value in (source_address, destination_port, protocol)) or (
                    source_port is None and not any_source_port):
                raise ValueError("a complete TCP or UDP tuple is required")
            if isinstance(source_address, str) and "/" in source_address:
                self._filter_network(source_address, recipe)
            else:
                try:
                    source_ip = ipaddress.IPv4Address(source_address)
                except (ipaddress.AddressValueError, TypeError):
                    raise ValueError("a canonical unicast IPv4 source address is required") from None
                if (str(source_ip) != source_address or source_ip.is_multicast or
                        source_ip.is_unspecified or int(source_ip) == 4294967295):
                    raise ValueError("a canonical unicast IPv4 source address is required")
            if ((not any_source_port and (type(source_port) is not int or not 0 <= source_port <= 65535)) or
                    type(destination_port) is not int or not 0 <= destination_port <= 65535 or
                    type(protocol) is not int or protocol not in (6, 17)):
                raise ValueError("TCP or UDP session tuple fields are invalid")
        for value, low, high in ((count, 1, 3 if recipe == "traceroute" else 8),
                                 (timeout, 1, 10), (max_bytes, 1000, 16000)):
            if type(value) is not int or not low <= value <= high:
                raise ValueError("diagnostic limits are invalid")

    def authorize(self, auth, recipe, address, interface, vdom=None, *, source_address=None, destination_port=None):
        auth.require_ssh_query("fortinet", "system_status")
        if not auth.fortios_output_standard_verified:
            raise ValueError("FortiOS output standard must be independently verified")
        if vdom is not None and vdom not in auth.read_inventory.get("diagnostic_vdoms",()):
            raise ValueError("diagnostic VDOM is not enrolled for this target")
        # The sniffer on the interface any spans every interface: like a named interface it runs only when the
        # target enrolls it (`any` in interfaces), also for ARP without an address.
        grants = [("diagnostic_recipes", recipe), ("interfaces", interface)]
        for category, value in grants:
            if value not in auth.read_inventory.get(category, ()):
                raise ValueError("diagnostic scope is not enrolled for this target")
        if interface == SNIFFER_ANY and recipe != "sniffer":
            raise ValueError("diagnostic scope is not enrolled for this target")
        if recipe == SPEEDTEST and str(destination_port) not in auth.read_inventory.get("flow_ports", ()):
            raise ValueError("speedtest destination port is not enrolled for this target")
        for value in (address, source_address):
            if value is None or value == "":  # "" = no address filter (firewall resources, validate)
                continue
            if recipe in PROBE_RECIPES and self.probe_target(value) == "name":
                # A DNS name target is enrolled like a FortiADC nslookup name.
                if value not in auth.read_inventory.get("diagnostic_names", ()):
                    raise ValueError("diagnostic scope is not enrolled for this target")
                continue
            try:
                self.enrolled_lookup(value, 6 if ":" in value else 4, auth.read_inventory)
            except ValueError:
                raise ValueError("diagnostic scope is not enrolled for this target") from None

    def _speedtest_preflight(self, shell, address, interface, source):

        addresses = shell.command("diagnose ip address list")
        binding = (rf"IP={re.escape(source)}->{re.escape(source)}/[0-9.]+ "
                   rf"index=[0-9]+ devname={re.escape(interface)}")
        if sum(re.fullmatch(binding, line.strip()) is not None for line in addresses.splitlines()) != 1:
            raise SourceNotLocal("the speedtest source address is not on the enrolled WAN interface")
        try:
            route = self.route_lookup(shell.command("get router info routing-table details " + address))
        except self.Unparsed:
            route = None
        if (route is None or ipaddress.IPv4Address(address) not in ipaddress.IPv4Network(route["prefix"])
                or {hop["interface"] for hop in route["next_hops"] if hop["fib"]} != {interface}):
            raise ScopeRefused("the speedtest server must have a verified route through the enrolled WAN interface")

    def _speedtest_options(self, text):
        try:
            options = fields(text)
        except ValueError:
            raise ScopeRefused("the TCP speedtest settings are ambiguous") from None
        if any(not options.get(key) for key in ("server-intf", "client-intf")):
            raise ScopeRefused("speedtest requires non-empty server-intf and client-intf settings for safe restoration")
        port = options.get("port", "")
        if (options.get("proto") != "TCP"
                or any(self.canonical_interface(options[key]) is None for key in ("server-intf", "client-intf"))
                or not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535):
            raise ScopeRefused("the TCP speedtest settings could not be verified and restored safely")
        # Verify the full baseline text on cleanup, including any fields we do not change.
        return {key: options[key] for key in ("server-intf", "client-intf", "port")}

    def run(self, shell, recipe, address, interface, count, timeout, vdom=None, *, reconnect=None,
            source_address=None, source_port=None, destination_port=None, protocol=None, window=None,
            any_source_port=False, support=None, log_category=None, log_subtype=None, log_action=None,
            close_with_operation=False,
            policy_id=None, sniffer_filter=None):
        """Run one bounded recipe. `support`, when a list, receives the firmware_support of the run."""
        partial = session_partial(recipe, source_address, source_port, destination_port, protocol, policy_id,
                                  any_source_port)
        part = filter_part(recipe, interface, log_category=log_category, partial=partial, sniffer_filter=sniffer_filter,
                           policy_id=policy_id)
        identity, domain, mode = self.status_identity(shell.command("get system status"))
        # startup: an identity outside the tested lists is not refused; firmware_support() reports it (support[0]).
        prefix_given = (recipe in ("sessions", "flow")
                        and any(isinstance(value, str) and "/" in value for value in (address, source_address)))
        probe = recipe in PROBE_RECIPES
        if support is not None:
            support[:] = [self.firmware_support(identity, recipe,
                                           tuple_given=source_address is not None and not probe and not partial and recipe != SPEEDTEST,
                                           prefix_given=prefix_given, address=address,
                                           source_given=probe and source_address is not None, filter_part=part)]
        if vdom is None and mode != "disable":
            raise UnsupportedPlatform("config_platform_not_supported: multi-VDOM diagnostics require an enrolled VDOM")
        if vdom is not None and vdom != domain:
            raise UnsupportedPlatform("config_platform_not_supported: the session is not scoped to the requested VDOM")
        # Multi-VDOM sessions: read inside the verified VDOM context and filter by its index (measured, verification).
        context = self.enter_vdom(shell, domain) if mode == "multiple" and recipe == "sessions" else None
        if recipe == "sniffer" and interface == SNIFFER_ANY:
            # The interface any has no owner to verify; it spans every interface, so only without VDOMs.
            if mode != "disable":
                raise ScopeRefused("the sniffer on the interface any is available only without VDOMs")
        else:
            try:
                interfaces=self.parse_interfaces(shell.command('show full-configuration system interface "'+interface+'"')).section("system interface")
            except Exception:
                raise ValueError("the interface owner cannot be verified") from None
            owner = None
            if interfaces is not None and set(interfaces.entries)=={interface}:
                owner = interfaces.entries[interface].value("vdom")
            if owner is None:
                raise ValueError("the interface owner cannot be verified")
            if owner!=domain:
                raise ScopeRefused("the enrolled interface belongs to another VDOM")
            if recipe == SPEEDTEST and interfaces.entries[interface].value("role") != "wan":
                raise ScopeRefused("speedtest requires an interface with the WAN role")
            info = _diagnose(shell, "diagnose netlink interface list " + interface, context)
            if not re.search(r"(?m)^if=" + re.escape(interface) + r"(?:\s|$)", info):
                raise ValueError("the enrolled interface is not visible in this session")
        if probe and source_address is not None:
            probe_source(shell, source_address)
        cleanup = []
        baseline = None
        display = None
        speedtest_previous = None
        try:
            if recipe == "traceroute" and ":" in address:
                # IPv6 traceroute is `execute tracert6` (FortiOS 7.6.8 has no traceroute6); it takes its
                # probes and interface as arguments and leaves no option state behind (measured 2026-11-17).
                command = "execute tracert6 -q " + str(count) + " -i " + interface + " " + address
            elif recipe in ("ping", "traceroute"):
                six = "6" if ":" in address else ""
                prefix = "execute " + recipe + six + "-options "
                display = prefix + "view-settings"
                baseline = shell.command(display)
                current = fields(baseline.split("Default Ping Options:", 1)[0])
                source = source_address or "auto"
                if recipe == "ping":
                    settings = (("repeat-count", "Repeat Count", str(count)),
                                ("timeout", "Timeout", "1"), ("interval", "Interval", "1"),
                                ("data-size", "Data Size", "56"), ("adaptive-ping", "Adaptive Ping", "disable"),
                                ("interface", "Interface", interface), ("source" + six, "Source Address", source),
                                ("use-sdwan", "Use SD-WAN", "no"))
                else:
                    settings = (("queries", "Number of probes per hop", str(count)),
                                ("device", "Device", interface), ("source", "Source Address", source),
                                ("use-sdwan", "Use SD-WAN", "no"))
                for option, label, value in settings:
                    previous = current.get(label)
                    shape = r"auto|[0-9A-Fa-f:.]{2,45}" if option == "source6" else r"[A-Za-z0-9_.-]{1,15}"
                    if previous is None or not re.fullmatch(shape, previous):
                        raise ValueError("diagnostic option state cannot be restored safely")
                    if option in ("source", "source6") and previous != "auto":
                        try:
                            (ipaddress.IPv6Address if six else ipaddress.IPv4Address)(previous)
                        except ValueError:
                            raise ValueError("diagnostic source state is invalid") from None
                    if option == "use-sdwan":
                        previous = {"no": "no", "disable": "no", "yes": "yes", "enable": "yes"}.get(previous)
                        if previous is None:
                            raise ValueError("diagnostic SD-WAN state is invalid")
                    cleanup.insert(0, prefix + option + " " + previous)
                    try:
                        shell.command(prefix + option + " " + value)
                    except StepRefused as refusal:
                        if option not in REFUSABLE_OPTIONS or refusal.output != (
                                "command parse error before '" + option + "'\nCommand fail. Return code -61"):
                            raise
                        del cleanup[0]
                        prompt = getattr(shell, "prompt", b"")
                        secondary = isinstance(prompt, bytes) and re.search(rb"\(Secondary\) [#$] $", prompt)
                        where = "this HA secondary member" if secondary else "this session"
                        reason = REFUSABLE_OPTIONS[option]
                        if option == "source" and source_address is not None:
                            reason = "use the requested source address"
                        raise OptionRefused(
                            "FortiOS refused '" + prefix + option + "' on " + where + ", so " + recipe +
                            " could not " + reason + " and was not run; the options it had set "
                            "were restored and verified." +
                            (" Run " + recipe + " on the HA primary." if where != "this session" else "")
                        ) from None
                # Ping6 also takes the interface as -I: measured on the 60F 7.6.8, a link-local target answers
                # only then ("connect: Invalid argument" with the interface option alone).
                command = ("execute ping6 -I " + interface + " " if six else "execute " + recipe + " ") + address
            elif recipe == SPEEDTEST:
                self._speedtest_preflight(shell, address, interface, source_address)
                display = SPEEDTEST_SHOW
                previous_text = shell.command(display)
                speedtest_previous = self._speedtest_options(previous_text)
                baseline = previous_text
                desired = {"server-intf": interface, "client-intf": interface, "port": str(destination_port)}
                for name, value in desired.items():
                    if speedtest_previous[name] != value:
                        cleanup.insert(0, f"diagnose traffictest {name} {speedtest_previous[name]}")
                        shell.command(f"diagnose traffictest {name} {value}")
                if self._speedtest_options(shell.command(display)) != desired:
                    raise ScopeRefused("the device did not apply the requested TCP speedtest settings")
                command = (
                    f"diagnose traffictest run -c {address} -B {source_address} -p {destination_port} "
                    f"-t {SPEEDTEST_SECONDS} -b {SPEEDTEST_KBPS * 1000}"
                )
            elif recipe == "sniffer":
                verbosity = " 1 "
                if sniffer_filter not in (None, "icmp"):
                    selector, verbosity = sniffer_selector(address, sniffer_filter, destination_port, protocol), " 4 "
                elif source_address is None:
                    selector = "host " + address + " and icmp"
                else:
                    transport = "tcp" if protocol == 6 else "udp"
                    selector = (transport + " and ((src host " + source_address +
                                " and src port " + str(source_port) + " and dst host " + address +
                                " and dst port " + str(destination_port) + ") or (src host " + address +
                                " and src port " + str(destination_port) + " and dst host " +
                                source_address + " and dst port " + str(source_port) + "))")
                command = 'diagnose sniffer packet ' + interface + ' "' + selector + '"' + verbosity + str(count) + ' l'
            elif recipe == "logs":
                display = "execute log filter dump"
                baseline = shell.command(display)
                log_filter(baseline)
                applied = baseline
                if log_category is not None:
                    # The filter is session-scoped (measured); the reconnect below verifies it in a new session.
                    steps, terms = _log_filter_steps(address, count, log_category, log_subtype, log_action, policy_id)
                    for step in steps:
                        if shell.command(step).strip():
                            raise ValueError("the device refused a log filter step")
                    applied = shell.command(display)
                    applied_log_filter(applied, log_category, terms, max(5, count))
                command = "execute log display"
            else:
                if recipe == "flow":
                    debug = shell.command("diagnose debug info")
                    if not re.search(r"(?mi)^debug output:[ \t]*disable[ \t]*$", debug):
                        raise ValueError("active debugging cannot be replaced")
                    if (support is not None
                            and re.search(r"(?mi)^console timestamp:[ \t]*enable[ \t]*$", debug)):
                        # Timestamped trace lines were tested on TIMESTAMP_IDENTITIES only; elsewhere a line of an
                        # unknown shape is not counted as a traced packet (flow_trace) and firmware_support is untested
                        # (message null, no warning).
                        support[:] = [self.firmware_support(identity, recipe, tuple_given=source_address is not None,
                                                       prefix_given=prefix_given, timestamped=True)]
                display = "diagnose sys session filter" if recipe == "sessions" else "diagnose debug flow filter"
                baseline = _diagnose(shell, display, context)
                empty_filter(baseline, recipe)
                cleanup.append(display + " clear")
                if partial:
                    # The client (src), the destination (dst), the destination port and the policy; any protocol.
                    expected = {}
                    for selector, label, value in (("src", "source ip", source_address), ("dst", "dest ip", address or None),
                                                   ("dport", "dest port", destination_port),
                                                   ("policy", "policy id", policy_id)):
                        if value is None:
                            continue
                        value = str(value)
                        operand = filter_operand(value)
                        shell.command(display + " " + selector + " " + operand +
                                      (" " + value if filter_range_repeats(identity) and operand == value else ""))
                        expected[label] = operand
                    applied_session_filter(_diagnose(shell, display, context), expected)
                elif source_address is not None:
                    expected = {}
                    for selector, label, value in (
                        ("src" if recipe == "sessions" else "saddr", "source ip", source_address),
                        ("dst" if recipe == "sessions" else "daddr", "dest ip", address),
                        ("sport", "source port", str(source_port)), ("dport", "dest port", str(destination_port)),
                        ("proto", "proto", str(protocol)),
                        ("policy", "policy id", None if policy_id is None else str(policy_id)),
                    ):
                        if (any_source_port and selector == "sport") or value is None:
                            continue
                        operand = filter_operand(value)
                        command_text = display + " " + selector + " " + operand
                        if (filter_range_repeats(identity) and (recipe == "sessions" or selector != "proto")
                                and operand == value):
                            command_text += " " + value
                        shell.command(command_text)
                        expected[label] = operand
                    if policy_id is not None:
                        # A policy with the whole tuple is a device filter too; the shown
                        # filter must hold every value (measured on the 60F: `policy id: 5-5` beside the tuple).
                        applied_session_filter(_diagnose(shell, display, context), expected)
                else:
                    shell.command(display + (" dst " if recipe == "sessions" else " addr ") + filter_operand(address))
                    shell.command(display + " proto 1")
                if recipe == "sessions":
                    if context is not None:
                        shell.command(display + " vd " + str(context))
                    command = "diagnose sys session list"
                else:
                    cleanup[0:0] = ["diagnose debug disable", "diagnose debug flow trace stop"]
                    shell.command("diagnose debug flow trace start " + str(count))
                    shell.command("diagnose debug enable")
                    command = None
            output, timed_out = _bounded(shell, command, timeout)
            if recipe == "logs":
                output = log_read(output, applied, address, count, window, timed_out)
            if context is not None:
                if not self.sessions_in_vdom(output, context):
                    raise ScopeRefused("a listed session does not belong to the requested VDOM")
            return output, timed_out, identity, domain
        finally:
            if recipe == "logs" and log_category is not None and close_with_operation:
                # The filter is session-local. The caller closes this SSH session
                # under the diagnostic lock, so a fresh session is unnecessary.
                restored = True
            else:
                restored = _restore(shell, cleanup, display, baseline, recipe)
            if context is not None and restored:
                leave_vdom(shell)
            if not restored:
                recovered = False
                if reconnect is not None and (cleanup or recipe == "logs"):
                    try:
                        with reconnect() as repair:
                            repair_identity, repair_domain, repair_mode = self.status_identity(
                                repair.command("get system status")
                            )
                            if repair_identity == identity and repair_domain == domain and repair_mode == mode and (
                                    context is None or self.enter_vdom(repair, domain) == context):
                                recovered = _restore(repair, cleanup, display, baseline, recipe)
                    except Exception:
                        recovered = False
                if not recovered:
                    raise RestoreUnverified("diagnostic state restoration could not be verified",
                                            speedtest_previous=speedtest_previous)

    def adc_validate(self, recipe, address, interface, count, timeout, max_bytes, vdom=None, health_check=None,
                     *, source_address=None, real_server=None):
        if real_server is not None:
            raise ValueError("real_server applies only to FortiADC session_list and persistence_list")
        if not isinstance(recipe, str) or recipe not in ADC_RECIPES:
            raise ValueError("unknown FortiADC diagnostic recipe")
        if recipe in ADC_TARGETS:
            try:
                if not isinstance(address, str) or self.validate_inventory_item(ADC_TARGETS[recipe], address) != address:
                    raise ValueError
            except ValueError:
                raise ValueError("a canonical DNS name or HTTP endpoint is required") from None
        else:
            _unicast_ipv4(address)
        if vdom is not None:
            raise UnsupportedPlatform("config_platform_not_supported: VDOM selection is deferred")
        if recipe in PROBE_RECIPES:
            if interface != "":
                self.validate_slot(interface, "fortiadc_interface")
            if source_address is not None:
                _unicast_ipv4(source_address, "a canonical unicast IPv4 source address is required")
        elif interface != "" or source_address is not None:
            raise ValueError("FortiADC source selectors apply only to ping and traceroute")
        if recipe == "health_check_verify":
            try:
                if not isinstance(health_check, str) or self.validate_inventory_item("adc_health_checks", health_check) != health_check:
                    raise ValueError
            except ValueError:
                raise ValueError("an enrolled FortiADC health check name is required") from None
            if interface != "" or type(count) is not int or not 1 <= count <= 5:
                raise ValueError("health_check_verify takes interface \"\" and count 1-5")
        elif type(count) is not int or count != 3 or health_check is not None:
            raise ValueError("FortiADC diagnostics take count 3; the appliance controls the ping repeat count")
        for value, low, high in ((timeout, 1, 60 if recipe in ("traceroute", "health_check_verify") else 10), (max_bytes, 1000, 16000)):
            if type(value) is not int or not low <= value <= high:
                raise ValueError("diagnostic limits are invalid")

    def _adc_probe_source(self, shell, interface, source_address):

        text = shell.exec_text("get system interface", 10)
        if self.CLI_REFUSAL.search(text):
            raise PermissionRefused("the account cannot read FortiADC interface addresses")
        try:
            addresses = self.interface_ipv4_addresses(text)
        except ValueError:
            raise SourceNotLocal("the FortiADC interface addresses could not be verified") from None
        selected = addresses.get(interface) if interface else None
        if ((interface and (selected is None or selected.is_unspecified))
                or (source_address is not None and ipaddress.IPv4Address(source_address) not in
                    ([selected] if interface else addresses.values()))):
            raise SourceNotLocal("the requested source is not configured on a matching FortiADC interface")
        return source_address if source_address is not None else str(selected)

    def adc_run(self, shell, recipe, address, timeout, count=3, health_check=None, *, interface="", source_address=None):
        identity = self.verify_identity(shell.command("get system status"))[0]
        if recipe == "http_probe":
            current = fields(shell.command("execute curl-option view-settings").split("Default Curl Options:", 1)[0])
            if current.get("Header") != "auto" or current.get("Raw data") != "auto":
                raise ValueError("the appliance curl options add a header or body; http_probe needs Header and Raw data auto")
        if recipe == "health_check_verify":
            command = ADC_RECIPES[recipe] + health_check + " dest-address " + address + " count " + str(count)
        else:
            command = ADC_RECIPES[recipe] + address
        if recipe in PROBE_RECIPES and (interface or source_address is not None):
            source = self._adc_probe_source(shell, interface, source_address)
            if recipe == "ping":
                output, timed_out = _adc_source_ping(shell, command, source, timeout)
            else:
                options = (["-i", interface] if interface else []) + (["-s", source] if source_address is not None else [])
                command = " ".join(("diagnose system traceroute", *options, address))
                try:
                    output, timed_out = _bounded(shell, command, timeout, 5)
                except StepRefused as error:
                    if self.diagnose_refused(command, error.output):
                        raise PermissionRefused("the account cannot run FortiADC traceroute with a source selector") from None
                    raise
        else:
            output, timed_out = _bounded(shell, command, timeout, 5)
        if timed_out:
            # The final interrupt echo belongs to Helper, not to the diagnostic answer.
            output = re.sub(r"\^C[ \t]*(?:\r?\n)*\Z", "", output)
        return output, timed_out, identity
