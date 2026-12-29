"""Cisco parts of the Helper engine: firmware, probes, configuration adapters and runbooks. The adapter choice also covers EOS and Junos.

The role passes the services of its engine as `_engine` and its host as `host` at each call. The modules of the read
layer load on first use."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from netops_core.transport_read import erase_backspaces as _erase_backspaces, pty_body as _pty_body
from netops_core import session as core_session
from netops_core import ssh as core_ssh
from netops_core import transport_read
from netops_core.formats import ConfigurationBudgetError, ConfigurationRefusedError, HiddenRecords
from netops_core.read.config_read import (
    CONFIG_PLATFORM_NOT_SUPPORTED, IDENTITY_UNVERIFIABLE, ConfigurationTransportFailed,
)
from netops_core.read.normalization import IdentityError, source_record


def __getattr__(name):
    # The query catalogue loads with the first read of this name, not with the module.
    if name != "_IOS_SECURITY_QUERIES":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from .query_catalog.cisco import IOS_SECURITY_QUERIES, XE_SECURITY_QUERIES
    _IOS_SECURITY_QUERIES = {"cisco_ios": IOS_SECURITY_QUERIES, "cisco_xe": XE_SECURITY_QUERIES}
    return globals().setdefault(name, _IOS_SECURITY_QUERIES)


class _NxosTraceTimeout(TimeoutError):
    def __init__(self, output: bytes):
        super().__init__("NX-OS traceroute timed out")
        self.output = output


_IOS_EXEC_PROMPT = re.compile(rb"(?:\A|\n)([A-Za-z0-9_.-]{1,63}[>#])[ \t]*\Z")
_IOS_LOGIN_PROMPT_QUIET_SECONDS = 0.25
_IOS_XE_INVALID_PROBE = re.compile(r"(?m)^[ \t]*% Invalid input detected at '\^' marker\.[ \t]*\Z")


def _ios_probe_prompt(auth, command: str, *, platform: str = "cisco_ios", _engine) -> tuple[int | None, str]:
    """Capture a bounded IOS probe through its final prompt, without terminal settings."""
    address = _engine._resolve_target_ipv4(auth)[0]
    known_hosts_line = _engine.host_key_line(auth, address, platform)
    try:
        with _engine._paced_connection(address, auth.port, platform):
            session = core_session.Session(
                address, auth.port, auth.login, _engine.DeviceCredential(auth), known_hosts_line,
                legacy_ssh=auth.legacy_ssh, timeout_seconds=_engine._SSH_READ_TIMEOUT_SECONDS,
                capture_max_bytes=_engine._SSH_CAPTURE_MAX_BYTES,
            )
            try:
                # A banner line can look like the prompt at the end of a PTY read.
                _, login = session.expect(
                    [_IOS_EXEC_PROMPT], _engine._SSH_LOGIN_TIMEOUT_SECONDS, quiet_seconds=_IOS_LOGIN_PROMPT_QUIET_SECONDS,
                )
                prompt = _IOS_EXEC_PROMPT.search(login)[1]
                session.discard(login)
                with transport_read.sending(_engine._charge_command):
                    session.send(command)
                if platform == "cisco_xe":
                    final_prompt = re.compile(rb"(?:\A|\n)" + re.escape(prompt) + rb"[ \t]*\Z")
                    index, answered = session.expect([final_prompt, b"--More--"], _engine._SSH_READ_TIMEOUT_SECONDS)
                    if index == 1:
                        return None, _erase_backspaces(answered.decode("utf-8", "replace").replace("\r", ""))
                else:
                    _, answered = session.expect([prompt], _engine._SSH_READ_TIMEOUT_SECONDS)
                # IOS can horizontally scroll a long command echo. Discard that first line.
                text = _erase_backspaces(answered.decode("utf-8", "replace").replace("\r", "")).rstrip(" \t")
                marker = prompt.decode("ascii")
                if not text.endswith(marker):
                    raise ValueError("the IOS probe did not reach its final prompt")
                body = "\n".join(text[:-len(marker)].split("\n")[1:]).strip()
                holder = _engine._READ_SCOPE.get()
                if (platform == "cisco_xe" and " source " in command and prompt.endswith(b"#")
                        and holder is not None and holder.get("product_identity") is not None
                        and _IOS_XE_INVALID_PROBE.search(body) and _engine._optional_command()):
                    # A '#' prompt can also belong to a lower privilege level.
                    try:
                        with transport_read.sending(_engine._charge_command):
                            session.send("show privilege")
                        _, privilege = session.expect([final_prompt], _engine._SSH_READ_TIMEOUT_SECONDS)
                        holder["xe_source_privileged"] = (
                            _pty_body(privilege.rstrip(b" \t"), "show privilege", prompt) == "Current privilege level is 15"
                        )
                    except core_session.SessionError:
                        pass  # Preserve the original refusal when privilege cannot be verified.
            finally:
                session.close()
    except core_session.SessionError:
        _engine._forget_host_key_line(address, auth.port)
        raise
    return None, body


def _ios_family_adapter(platform, *, _engine):
    """The adapter module of the Cisco IOS, IOS XE, NX-OS, Arista EOS and Junos (junos config) configuration reads."""
    if adapter := _engine.ju_page()._ios_family_adapter(platform):
        return adapter
    if platform == 'cisco_nxos':
        from . import config_cisco_nxos_adapter as adapter
        return adapter
    if adapter := _engine.ar_page()._ios_family_adapter(platform):
        return adapter
    if platform == 'cisco_xe':
        from . import config_cisco_xe_adapter as adapter
        return adapter
    if platform == 'cisco_ios':
        from . import config_cisco_ios_adapter as adapter
        return adapter
    raise ValueError('config_platform_not_supported')


def _ios_family_redactor(platform, *, _engine):
    """The running-config stream consumer class of the adapter's redaction profile (POLICY_DESCRIPTOR[1])."""
    if platform == 'cisco_nxos':
        from . import hcfg
        return hcfg.config_indented__NxosStreamRedactor
    if family := _engine.capture_families().get(platform):
        return _engine.bind_redactor(family._ios_family_redactor(platform))
    from .config_cisco_ios import StreamRedactor
    return StreamRedactor


def _adapter_platform(adapter, platform):
    """The platform an adapter reads for: its single PLATFORM, or the requested one of its PLATFORMS (Junos)."""
    platforms = getattr(adapter, 'PLATFORMS', None)
    return platform if platforms is not None and platform in platforms else adapter.PLATFORM


def _ios_capture_consumer(command, stdout_consumer, platform='cisco_ios', *, _engine, host) -> bool:
    """Allow only fixed adapter capture commands and a bounded configuration consumer."""
    from . import config_cisco_projection
    adapter = _ios_family_adapter(platform, _engine=_engine)
    return ((command in (adapter.COMMAND, getattr(adapter, 'STARTUP_COMMAND', adapter.COMMAND))
             or platform == 'cisco_nxos' and config_cisco_projection.nxos_defaults_command(command))
            and getattr(stdout_consumer, '__module__', None) == host.configuration.bounded_consumer.__module__
            and getattr(stdout_consumer, '__qualname__', None) == 'bounded_consumer.<locals>.feed')


_NXOS_PROBES = frozenset({"ping", "ping_source", "ping6", "ping6_source",
                          "traceroute", "traceroute_source", "traceroute6", "traceroute6_source"})


def _nxos_probe_complete(query, text, parameters):
    """Recognize completion, not connectivity success; a lost ping is still a measurement."""
    if query.startswith("ping"):
        counts = re.search(r"(?m)^5 packets transmitted, ([0-5]) packets received, [0-9.]+% packet loss\s*$", text)
        return counts is not None
    # NX-OS SSH exec omits the traceroute banner. A hop ends with all three
    # probe answers. Earlier hops alone must never look like a completed trace.
    for line in text.splitlines():
        hop = re.match(r"^\s*(\d+)\s+(.+)$", line)
        if not hop:
            continue
        answers = re.findall(r"\b[0-9.]+ ms\b|\*", hop[2])
        reached = re.search(r"(?<![0-9A-Fa-f:.])" + re.escape(parameters["address"]) + r"(?![0-9A-Fa-f:.])", hop[2])
        if len(answers) >= 3 and (reached or int(hop[1]) == 30 or re.search(r"![A-Z]", hop[2])):
            return True
    return False


_NXOS_LINK_READS = frozenset({
    "interface_details", "interface_transceiver", "stp_detail", "stp_interface_detail", "stp_mst",
    "port_channel_database", "lacp_interface", "port_channel_load_balance", "vpc_status",
    "vpc_member_consistency", "vpc_interface_consistency", "lldp_neighbor_interface", "cdp_neighbor_interface",
})


def _nxos_firmware(holder, query, *, _engine):
    from .query_catalog.cisco import (
        NXOS_FORWARDING_QUERIES, NXOS_MANAGEMENT_QUERIES, NXOS_OPERATIONAL_QUERIES, NXOS_OVERLAY_QUERIES,
        NXOS_QOS_HARDWARE_QUERIES,
    )
    identity = holder.get("device_identity")
    if not identity or query not in (_NXOS_LINK_READS | NXOS_FORWARDING_QUERIES.keys() | NXOS_QOS_HARDWARE_QUERIES.keys()
                                     | NXOS_OPERATIONAL_QUERIES.keys() | NXOS_MANAGEMENT_QUERIES | NXOS_OVERLAY_QUERIES.keys()
                                     | {"access_lists", "dhcp_snooping_binding"}):
        return {}
    from netops_core import tested

    # DOM uses manufacturer's output. The GNS3 image does not measure a physical module.
    versions = ("10.6(x)",) if query == "interface_transceiver" else ("9.3(12)",)
    return _engine._firmware_fields(tested.support("NX-OS", identity.version, versions,
                                           model=identity.model, function=query))


def _ios_security_firmware(holder, profile, query, *, _engine):
    identity = holder.get("device_identity")
    if not identity:
        return {}
    from netops_core import tested

    family, versions = (("IOS XE", ("17.18.2",)) if profile == "cisco_xe"
                        else ("IOS", ("15.2(20200924:215240)", "15.9(3)M12")))
    return _engine._firmware_fields(tested.support(family, identity.version, versions,
                                          model=identity.model, function=query))


def _ios_xe_port_firmware(holder, query, *, _engine):
    from .query_catalog.cisco import IOS_XE_PORT_QUERIES
    identity = holder.get("device_identity")
    if not identity or query not in IOS_XE_PORT_QUERIES.keys() | {"interface_transceiver", "interface_details", "interface_errors"}:
        return {}
    from netops_core import tested

    versions = {"power_inline_detail": ("17.14.x",), "interface_transceiver": ("17.13.x",)}.get(query, ("17.18.2",))
    return _engine._firmware_fields(tested.support(
        "IOS XE", identity.version, versions, model=identity.model, function=query,
    ))


def _nxos_ports_read(platform, query, text, parameters, state, rc, identity=None, *, host):
    if platform != 'cisco_nxos':
        return {}
    from . import switch_vpc
    if query in ('vpc_interface_consistency', 'vpc_member_consistency'):
        return {'vpc_consistency': switch_vpc.consistency(text, state)}
    table = {
        'stp_interface_detail': 'stp_port_counters',
        'lacp_interface': 'lag_member', 'lldp_neighbor_interface': 'lldp_neighbor',
        'cdp_neighbor_interface': 'cdp_neighbor',
    }.get(query)
    if table is None:
        return {}
    interface = (parameters or {}).get('interface')
    field = 'local_port' if table.endswith('_neighbor') else 'port'
    filters = {field: host.tables.port(interface)} if interface else None
    return {'normalized': host.tables.parse(platform, table, query, text, rc=rc, status=state, filters=filters,
                                            identity=identity)}


def _ios_ports_read(platform, query, text, parameters, state, version):
    """Cisco port, STP, LACP, PoE and neighbor summaries over the redacted capture."""
    from . import ios_ports
    return ios_ports.read(query, text, parameters, state, version=version, profile=platform)


_IOS_PROBES = frozenset({
    "ping", "ping_source", "ping_vrf", "ping_vrf_source", "ping_ipv6", "ping_ipv6_source",
    "traceroute", "traceroute_source", "traceroute_vrf", "traceroute_vrf_source",
})
_IOS_XE_TRACE_HOP = re.compile(
    r"([1-5])[ \t]+(\*|([0-9a-fA-F:.]+)(?: \[AS \d+\])?"
    r"(?: \[MPLS: Labels? ([0-9]+(?:/[0-9]+)*) Exp [0-9]+\])?"
    r"(?: \([^()]+\))?[ \t]+\d+ msec)"
)
_IOS_XE_PING_SENT = re.compile(r"Sending (\d+), \d+-byte ICMP Echos to (\S+), timeout is (\d+) seconds:")
_IOS_XE_PING_TOTAL = re.compile(
    r"Success rate is (\d+) percent \((\d+)/(\d+)\)(?:, round-trip min/avg/max = \d+/\d+/\d+ ms)?"
)


def _ios_probe_result(query, text, parameters, state, *, host):
    """Expose measured loss/hops; a missing ping footer is never a completed probe."""
    status = state or "unparsed"
    summary = {"destination": parameters["address"],
               "source_interface": parameters.get("source"), "vrf": parameters.get("vrf")}
    if re.search(r"(?mi)^% (?:Unrecognized host or address, or protocol not running|VRF .*does not exist)", text):
        status = "not_configured"
    if status == "ok":
        if query.startswith("ping"):
            found = re.search(r"Success rate is (\d+) percent \((\d+)/(\d+)\)", text)
            sent = re.search(r"Sending (\d+),", text)
            if not found or not sent or int(found[3]) != 5 or int(sent[1]) != 5 or not 0 <= int(found[2]) <= 5 or int(found[1]) != int(found[2]) * 20:
                status = "unparsed"
            else:
                summary.update(sent=5, received=int(found[2]), loss_percent=100-int(found[1]),
                               reachable=int(found[2]) > 0, timeout_seconds=1)
        else:
            hops = re.findall(r"(?m)^ *([1-5]) +([^\n]+)$", text)
            if "Tracing the route to " not in text or not hops:
                status = "unparsed"
            else:
                summary.update(max_hops=5, probes_per_hop=1, timeout_seconds=1,
                               hops=[{"hop": int(number), "result": body.strip()} for number, body in hops])
                summary["reached_destination"] = any(
                    parameters["address"] in row["result"].split() for row in summary["hops"])
    envelope = host.normalization.response_envelope(
        "cisco_ios", status, [source_record(query, text, status)], identity_coverage=False)
    envelope["coverage"]["complete"] = status == "ok"
    return {"probe": summary, "normalized": envelope}


def _ios_xe_ping(lines, destination, source_interface, vrf):
    if len(lines) < 3:
        return None
    sent = _IOS_XE_PING_SENT.fullmatch(lines[0])
    total = _IOS_XE_PING_TOTAL.fullmatch(lines[-1])
    if not sent or not total or sent[1] != "5" or sent[3] != "1" or ipaddress.ip_address(sent[2]) != destination:
        return None
    replies = lines[1:-1]
    source = None
    prefix = "Packet sent with a source address of "
    if replies[0].startswith(prefix):
        address, _, zone = replies[0].removeprefix(prefix).partition("%")
        source = ipaddress.ip_address(address)
        if source.version != destination.version or (zone and zone != vrf):
            return None
        replies = replies[1:]
    if source_interface and source is None:
        return None
    progress = "".join(replies)
    received = progress.count("!")
    if (not re.fullmatch(r"[!.UQM?&]{5}", progress)
            or (int(total[1]), int(total[2]), int(total[3])) != (received * 20, received, 5)):
        return None
    return {"sent": 5, "received": received, "loss_percent": 100 - received * 20,
            "reachable": received > 0, "timeout_seconds": 1,
            **({"source_address": str(source)} if source is not None else {})}


def _ios_xe_trace(lines, destination):
    header = "Tracing the route to "
    if not lines or not lines[0].startswith(header) or ipaddress.ip_address(lines[0][len(header):]) != destination:
        return None
    rows = lines[1:]
    if rows and rows[0] == "VRF info: (vrf in name/id, vrf out name/id)":
        rows = rows[1:]
    exhausted = bool(rows and rows[-1] == "Destination not found inside max hopcount diameter.")
    if exhausted:
        rows = rows[:-1]
    hops = []
    destination_replied = False
    for number, row in enumerate(rows, 1):
        hop = _IOS_XE_TRACE_HOP.fullmatch(row)
        if not hop or int(hop[1]) != number or destination_replied:
            return None
        if hop[3]:
            address = ipaddress.ip_address(hop[3])
            if address.version != destination.version:
                return None
            destination_replied = address == destination
        measured = {"hop": number, "result": hop[2]}
        if hop[4]:
            measured["mpls_labels"] = [int(label) for label in hop[4].split("/")]
        hops.append(measured)
    if not hops or (exhausted and (destination_replied or len(hops) != 5)):
        return None
    # The verified EXEC prompt also ends traces to a target that replies from another address.
    ended_early = len(hops) < 5 and hops[-1]["result"] != "*"
    if len(hops) < 5 and not ended_early:
        return None
    return {"max_hops": 5, "probes_per_hop": 1, "timeout_seconds": 1,
            "hops": hops, "reached_destination": destination_replied or ended_early,
            "destination_replied": destination_replied}


def _ios_xe_probe_result(query, text, parameters, state, *, host):
    destination = ipaddress.ip_address(parameters["address"])
    source = parameters.get("source")
    vrf = parameters.get("vrf")
    measurement = None
    if state == "ok":
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if lines and lines[0] == "Type escape sequence to abort.":
            lines.pop(0)
            try:
                measurement = (_ios_xe_ping(lines, destination, source, vrf) if query.startswith("ping")
                               else _ios_xe_trace(lines, destination))
            except ValueError:  # The device printed a malformed address.
                pass
        if measurement is None:
            state = "unparsed"
    envelope = host.normalization.response_envelope(
        "cisco_xe", state, [source_record(query, text, state)], identity_coverage=False,
    )
    envelope["coverage"]["complete"] = measurement is not None
    if measurement is None:
        return {"ok": False, "complete": False, "normalized": envelope, "error_code": "incomplete_output",
                "error": "The device did not return a complete, recognized probe result"}
    return {"probe": {"destination": str(destination), "source_interface": source, "vrf": vrf, **measurement},
            "normalized": envelope}


def _ios_routing_read(query, text, parameters, state, platform="cisco_ios", *, host):
    if platform == "cisco_ios" and query in _IOS_PROBES:
        return _ios_probe_result(query, text, parameters, state, host=host)
    from . import hdiag
    return hdiag.triage_routing__ios_read(query, text, parameters, state, platform)


def _c9800_triage_read(auth, query, parameters=None, *, _engine):
    try:
        return _engine.triage_wifi_read(auth, "cisco_xe", query, parameters)
    except _engine.PolicyScopeError:
        return {"ok": False, "reason": "permission_denied"}


def _cisco_runbook(auth, tool, *, _engine, host, **args):
    from netops_core import tested
    from . import hdiag

    platform = auth.ssh_platform
    plan = hdiag.triage_routing__cisco_runbook_plan(tool, args)
    auth.require_ssh_query(platform, "version")
    auth.require_tcp_port(auth.port)
    for field, category, kind in (
        ("address", "addresses", "ipv4_address"), ("src", "addresses", "ipv4_address"),
        ("dst", "addresses", "ipv4_address"), ("vrf", "vrfs", "vrf"),
        ("interface", "interfaces", "interface" if tool == "triage_flow" else platform + "_interface"),
    ):
        if (value := args.get(field)) is not None:
            host.read_policy.validate_slot(value, kind)
            if value not in auth.read_inventory.get(category, ()):
                raise _engine.PolicyScopeError(f"{field} is outside target policy")
    for query, parameters in plan:
        if query in auth.enabled_queries:
            _engine._ssh_read_state(auth, platform, query, parameters)

    def read(query, parameters):
        if query not in auth.enabled_queries:
            return {"ok": False, "reason": "query_not_enabled"}
        # Flow learns the VRF from the device after proxy admission. It must
        # still pass the same enrollment and typed catalogue checks.
        if query in {"vrf_route_lookup", "vrf_cef_lookup"} and parameters["vrf"] not in auth.read_inventory.get("vrfs", ()):
            return {"ok": False, "reason": "scope_refused"}
        return _engine._ssh_read(auth, platform, query, parameters, 0, 48_000)

    runbook = hdiag.triage_routing__CiscoRunbook(read, plan, platform)
    identity = None
    text = runbook.capture("version")
    if text:
        try:
            identity = host.normalization.parse_identity(platform, text, [])
        except IdentityError:
            pass
    if identity is None:
        runbook.unknown("identity", "version")
        checks = {
            "interface_details": "link", "stp_tree": "spanning_tree", "route_lookup": "route",
            "vrf_route_lookup": "route", "vrf_arp_table": "vrf_neighbor", "ip_sla_statistics": "ip_sla",
            "cef_lookup": "cef", "ip_interface_details": "ingress_acl", "ip_policy": "ip_policy",
        }
        for query, _ in plan:
            if query in checks:
                check = checks[query]
                table = {"table": None if tool == "triage_flow" else args["vrf"] or "global"} if check in {"route", "cef"} else {}
                runbook.found(check, "unknown", query=query, reason="identity_unavailable", **table)
    elif tool == "triage_port":
        hdiag.triage_routing__run_cisco_port(runbook, args["interface"])
    elif tool == "triage_routing":
        hdiag.triage_routing__run_cisco_routing(runbook, args["address"], args["vrf"], args["sla_id"])
    else:
        hdiag.triage_flow__run_cisco_flow(runbook, args["interface"], args["dst"])
    os_name, versions = hdiag.triage_routing__CISCO_RUNBOOK_TESTED[platform]
    identity_fields = identity or {}
    return {"target": auth.alias, "platform": platform, "identity": identity, **args, **runbook.result(),
            **({"packet_disposition": "unknown"} if tool == "triage_flow" else {}),
            **_engine._firmware_fields(tested.support(os_name, identity_fields.get("os_version"), versions,
                                              model=identity_fields.get("model"), function=tool))}


def triage_nxos_path(auth, interface: str, address: str, *, _engine) -> dict[str, Any]:
    """Correlate existing authorized NX-OS reads for one port and destination."""
    # The audit records the arguments of the operation, so the services stay outside its signature.
    @_engine._audit_device_call
    def triage_nxos_path(auth, interface: str, address: str) -> dict[str, Any]:
        from netops_core import tested
        from . import hdiag

        platform = "cisco_nxos"
        plan = hdiag.triage_flow__nxos_path_plan(interface, address)
        for query, parameters in plan:
            if query in hdiag.triage_flow__NXOS_PATH_REQUIRED or query in auth.enabled_queries:
                _engine._ssh_read_state(auth, platform, query, parameters)

        def read(query, parameters):
            if query not in auth.enabled_queries:
                return {"ok": False, "reason": "query_not_enabled"}
            return _engine._ssh_read(auth, platform, query, parameters, 0, 48_000)

        result = hdiag.triage_flow__nxos_path_run(read, interface, address)
        identity = result["identity"] or {}
        return {"target": auth.alias, **result, **_engine._firmware_fields(tested.support(
            "NX-OS", identity.get("os_version"), ("9.3(12)",),
            model=identity.get("model"), function="triage_nxos_path",
        ))}

    return triage_nxos_path(auth, interface, address)


def _ios_config_read(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
                     platform='cisco_ios', *, persist=False, _engine, host):
    """Cisco IOS, IOS XE, NX-OS or Arista EOS configuration read with the adapter's fixed read command, through the adapter's stream consumer (one admitted option set)."""
    adapter = _ios_family_adapter(platform, _engine=_engine)
    try:
        return _ios_capture(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
                            platform, persist=persist, _engine=_engine, host=host)
    except ConfigurationTransportFailed as failure:
        return {'ok': False, 'target': auth.alias, 'platform': _adapter_platform(adapter, platform),
                'section': section, **_engine._transport_failure(failure.code, auth)}


def _ios_identity(auth, platform='cisco_ios', *, _engine):
    """One protected exec ``show version`` read, bounded by the adapter; anything else withholds before the capture."""
    adapter = _ios_family_adapter(platform, _engine=_engine)
    platform = _adapter_platform(adapter, platform)
    (command,) = adapter.IDENTITY_COMMANDS
    try:
        rc, status = _engine.read_from_device(auth, platform, command)
    except Exception as exc:
        _engine._raise_transport(exc)
        raise ValueError('configuration transport-failed during identity read; output withheld') from None
    if rc != 0 or type(status) is not str or _engine._cli_refused(platform, status):
        _engine._identity_refused()
    try:
        return adapter.verify_identity(status)
    except ValueError:
        raise _engine.ConfigurationRefusal(CONFIG_PLATFORM_NOT_SUPPORTED, IDENTITY_UNVERIFIABLE) from None


def _ios_capture(auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults, view,
                 platform='cisco_ios', *, comparison_view=None, persist=False, _engine, host):
    from . import config_cisco_projection
    configuration = host.configuration
    adapter = _ios_family_adapter(platform, _engine=_engine)
    platform = _adapter_platform(adapter, platform)
    redactor = _ios_family_redactor(platform, _engine=_engine)
    command = adapter.read_command(section, include_all, include_defaults, redaction)
    projecting = platform in config_cisco_projection.PLATFORMS and section != 'all'
    if projecting and comparison_view is not None:
        raise ValueError(_engine.INCOMPARABLE)
    if comparison_view == 'startup':
        command = adapter.STARTUP_COMMAND
    configuration.page_arguments(offset, limit)
    # Credentials plus the private session handoff, as for EXOS: redaction input only; the snapshot
    # scope stays the target/credential HMAC.
    forbidden = auth.redaction_secrets
    whole = None
    with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, platform)):
        if snapshot_id:
            cached = configuration.get_full_snapshot(auth, snapshot_id, section, platform=platform,
                                                       include_defaults=include_defaults)
            if cached.profile != adapter.PROFILE or not adapter.firmware_record(cached.firmware):
                raise ValueError('configuration snapshot policy mismatch')
            if configuration.response_content(cached.text, forbidden) is not cached.text:
                # The session gained a secret after this capture: refuse, a fresh capture redacts it.
                raise _engine._pagination_refused(_engine._CONFIG_REDACTION_CHANGED)
            text, count, firmware, identity = cached.text, cached.redacted_count, cached.firmware, snapshot_id
            metadata = configuration.snapshot_metadata(cached)
            if metadata.get('comparison_view') == 'startup':
                command = adapter.STARTUP_COMMAND
        else:
            if snapshot_id != '' or offset != 0:
                raise ValueError('a nonzero page offset requires an existing snapshot')
            firmware, metadata = _ios_identity(auth, platform, _engine=_engine)
            if comparison_view is not None and platform == 'cisco_nxos':
                try:
                    rc, output = _engine.read_from_device(auth, platform, command + ' | count')
                except (*_engine._TRANSPORT_EXCEPTIONS, ValueError) as exc:
                    _engine._raise_transport(exc)
                    raise ValueError('configuration stream-incomplete; output withheld') from None
                if rc != 0:
                    raise ValueError('configuration device-refused during count; output withheld')
                expected_lines = adapter.line_count(output)
                if expected_lines is None:
                    raise ValueError('configuration stream-incomplete; output withheld')
                capture = adapter.ComparisonRedactor(forbidden, section, limits=auth.configuration_limits,
                                                     command=command, expected_lines=expected_lines)
            elif projecting and include_defaults:
                capture = adapter.InterfaceDefaultsRedactor(forbidden, limits=auth.configuration_limits,
                                                            command=command)
            elif projecting:
                capture = redactor(forbidden, 'all', limits=auth.configuration_limits, projection=True)
            elif comparison_view is not None and platform == 'cisco_ios':
                capture = redactor(forbidden, section, limits=auth.configuration_limits, comparison=True)
            elif comparison := _engine.ar_page()._ios_capture(platform, comparison_view):
                capture = _engine.bind_redactor(comparison)(forbidden, section, limits=auth.configuration_limits,
                                                            command=command)
            elif platform == 'cisco_xe':
                capture = redactor(forbidden, section, limits=auth.configuration_limits,
                                   comparison_view=comparison_view)
            else:
                capture = redactor(forbidden, section, limits=auth.configuration_limits)
            if comparison_view is not None:
                metadata['comparison_view'] = comparison_view
            try:
                try:
                    rc, raw = _engine.read_from_device(auth, platform, command,
                                               stdout_consumer=configuration.bounded_consumer(capture.feed))
                except core_ssh.OutputLimitError:
                    raise ValueError('configuration capture-limit-exceeded; output withheld') from None
                except core_ssh.OutputConsumerError as exc:
                    failure = exc.__context__
                    if isinstance(failure, ConfigurationBudgetError):
                        raise ConfigurationBudgetError(
                            'configuration memory budget exhausted for target; output withheld') from None
                    if isinstance(failure, ConfigurationRefusedError):
                        raise ConfigurationRefusedError() from None
                    if isinstance(failure, configuration.ConfigurationRedactionError):
                        raise configuration.ConfigurationRedactionError(failure.reason, line=failure.line) from None
                    raise configuration.ConfigurationRedactionError('redaction-unverifiable') from None
                except (configuration.ConfigurationRedactionError, ConfigurationBudgetError, ConfigurationRefusedError):
                    raise
                except ValueError as exc:
                    _engine._raise_transport(exc)
                    raise ValueError('configuration transport-contract-failed; output withheld') from None
                except Exception as exc:
                    _engine._raise_transport(exc)
                    raise ValueError('configuration transport-failed during capture; output withheld') from None
                if rc != 0:
                    raise ValueError('configuration device-refused during capture; output withheld')
                if raw:
                    raise ValueError('configuration transport-contract-failed; output withheld')
                text, hidden, count = capture.finish()
                if count != len(hidden):
                    raise ValueError('configuration capture-failed; output withheld')
                # The IOS/NX-OS/EOS consumers' generic hidden records (ordinal + label digest) only back its
                # count; like EXOS, a full-profile snapshot keeps none (config_diff compares only the visible text).
                hidden = HiddenRecords()
                metadata = adapter.assess(metadata, capture.summary())
                if projecting:
                    whole = text
                    text, metadata['section_matches'] = config_cisco_projection.select(text, platform, section, forbidden)
                    metadata['configuration_complete'] = False
                    metadata['visibility_limitations'].append('requested-section-only')
                # The stored, hashed and paged text is what the client receives after proxy and worker.
                text = configuration.response_content(text, forbidden)
                identity = configuration.store(auth, text, hidden, count, section, firmware,
                                               platform=platform, profile=adapter.PROFILE,
                                               include_defaults=include_defaults, metadata=metadata)
            except configuration.ConfigurationRedactionError as exc:
                location = '' if projecting else exc.location
                raise ValueError('configuration ' + exc.reason + location + '; output withheld') from None
            except ConfigurationRefusedError:
                raise ValueError('configuration device-refused during capture; output withheld') from None
            except ValueError:
                raise
            except Exception:
                raise ValueError('configuration capture-failed; output withheld') from None
            finally:
                capture.close()
        capture = hidden = cached = None
        try:
            if whole is not None:
                # The strict view of a section is selected from the strict view of the whole capture.
                from . import hcfg
                hcfg.config_visibility__capture_section(auth, identity, platform, section, whole, text, firmware)
                whole = None
            if persist:
                return configuration.retain_backup(auth, identity, section, platform=platform)
            view_fields = _engine._filtered_view(
                configuration, identity, view, offset, limit,
                lambda: configuration.get_full_snapshot(auth, identity, section, platform=platform,
                                                        include_defaults=include_defaults), forbidden,
                current=bool(snapshot_id))
            response = {'ok': True, 'target': auth.alias, 'platform': platform,
                        'view': metadata.get('comparison_view', 'running'),
                        'snapshot_id': identity, 'snapshot_sha256': configuration.content_digest(text),
                        'redaction_profile': adapter.PROFILE,
                        'redaction_version': _engine.profile_redaction_version(platform, adapter.PROFILE),
                        'redacted_count': count,
                        'redaction': 'full', 'include_defaults': include_defaults,
                        'capture_complete': not projecting or platform != 'cisco_nxos',
                        'section': section, 'command': command, **metadata,
                        'firmware': dict(zip(('model', 'version', 'build'), firmware)),
                        **_engine._config_firmware_fields(adapter, firmware), **view_fields}
            text = None
            return response
        except BaseException:
            if not snapshot_id:
                configuration.discard_snapshot(identity)
            raise


def _startup_live_diff(auth, adapter, *, _engine, host):
    captures = []
    try:
        for source in adapter.LIVE_DIFF:
            captured = _ios_capture(auth, 'all', True, '', 0, 1, 'full', False,
                                    (None, 0, None, None), adapter.PLATFORM, comparison_view=source,
                                    _engine=_engine, host=host)
            captures.append(captured['snapshot_id'])
    except BaseException:
        for identity in captures:
            host.configuration.discard_snapshot(identity)
        raise
    status = None
    try:
        rc, output = _engine.read_from_device(auth, adapter.PLATFORM, adapter.DIFF_COMMAND)
        if rc == 0 and not _engine._cli_refused(adapter.PLATFORM, output):
            status = adapter.native_diff_status(output)
    except (*_engine._TRANSPORT_EXCEPTIONS, ValueError):
        # The two redacted captures are still usable when the auxiliary native check fails.
        pass
    firmware_fields = {key: captured[key] for key in ('firmware_support', 'warnings') if key in captured}
    return captures[0], captures[1], status, firmware_fields


def vpc_compare(auths: list, vpc_id: str, *, _engine, host) -> dict[str, Any]:
    """Compare exactly two enrolled NX-OS targets using only their enabled reads."""
    from . import switch_vpc

    number = int(host.read_policy.validate_slot(vpc_id, 'vpc_id'))
    profile = 'cisco_nxos'
    if (len(auths) != 2 or len({auth.alias for auth in auths}) != 2
            or len({(auth.host, auth.port) for auth in auths}) != 2
            or any(auth.ssh_platform != profile for auth in auths)):
        raise ValueError('vpc_compare requires two distinct enrolled NX-OS targets')
    queries = (('vpc_status', None), ('vpc_member_consistency', {'vpc_id': vpc_id}))
    for auth in auths:
        for query, parameters in queries:
            _engine._ssh_read_state(auth, profile, query, parameters)

    observations = []
    for auth in auths:
        brief, parameters = (_engine.ssh_read(auth, profile, query, values, 0, 16000) for query, values in queries)
        source_states = []
        for (query, _), result, key in zip(queries, (brief, parameters), ('vpc', 'vpc_consistency')):
            state = result.get(key, {}).get('state') or result.get('status') or result.get('error_code')
            source_states.append({'query': query, 'status': state, 'content_sha256': result.get('content_sha256'),
                                  **{name: result[name] for name in ('firmware_support', 'warnings') if name in result}})
        observations.append({'target': auth.alias, 'sources': source_states,
                             'vpc': brief.get('vpc', {}), 'consistency': parameters.get('vpc_consistency', {})})
    result = switch_vpc.compare(observations, number)
    return {'ok': result['state'] != 'incomplete', **result}
