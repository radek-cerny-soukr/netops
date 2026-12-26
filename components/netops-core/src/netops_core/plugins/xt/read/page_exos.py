"""Switch Engine (EXOS) in an SSH read page of the Helper: the firmware warning, the log evidence and the page steps.

The step functions take the state `p` of the read at the fixed points of the page. `engine` is the Helper engine; its
names are read from it at each use."""

from __future__ import annotations

from netops_core import firmware_warnings
from netops_core import tested as core_tested

from . import log_exos, read_exos_services

_EXOS_BLANK_STATUS_250_QUERIES = frozenset({"bfd_sessions", "ospf_interfaces", "ospf_lsdb", "ospf_neighbors"})
_EXOS_LOG_QUERIES = frozenset({"log_messages", "log_warnings"})

# ExtremeXOS / Switch Engine traceroute has no hop limit or probe wait (33.7.1 command reference: vr, ttl, from,
# port, icmp; measured on 33.7.1.6-patch1-32: `ttl N` sets the first hop and the trace still runs to hop 30). A
# destination or path that does not answer prints 30 lines of `*` in about 100 seconds, beyond the read deadline.
_EXOS_TRACEROUTE_QUERIES = frozenset({"traceroute", "traceroute_source"})
_EXOS_TRACEROUTE_TIMEOUT = (
    "The traceroute did not finish before the Helper read deadline (60 seconds): Switch Engine traces up to 30 hops "
    "with three probes per hop and has no option to limit the hops or the wait, so a destination or path that does "
    "not answer traceroute takes about 100 seconds. When other queries of this target answer, SSH and reachability "
    "are not the cause; check the path with ping or trace an address that answers")


def _exos_warning_model(engine, auth, read) -> None:
    """Name the model in the firmware warning of an EXOS catalogue read.

    `show version` prints no model; `show switch` (System Type) does, and the Core observation of the read
    completes the warning. Read once per result, only when the firmware is not a tested one and no model is
    known yet; a failed read leaves the warning without a model and never fails the query. A planned read has an
    exact command budget for its sources, so it never adds this read.
    """
    if engine._PLANNED_COMMANDS.get() is not None:
        return
    version = firmware_warnings.observed_version(auth.alias)
    support = core_tested.device_firmware("exos", version) if version else None
    if support is None or support["status"] == core_tested.TESTED or firmware_warnings.observed_model(auth.alias):
        return
    try:
        read(auth, "exos", engine.READ_QUERIES["exos"]["switch"].command)
    except Exception:
        pass


def _exos_log_evidence(engine, auth, command: str, parse):
    # Isolate optional reads from the primary capture's stderr and keep only parsed timestamps.
    with engine._scope_capture() as holder:
        try:
            rc, output = engine.read_from_device(auth, "exos", command)
        except Exception:
            return None
        state = engine.normalization.output_status(
            output, rc=rc, profile="exos", command=command,
            truncated=len(output.encode("utf-8")) > engine._SSH_CAPTURE_MAX_BYTES)
        if rc != 0 or state != "ok" or holder.get("unexpected_stderr"):
            return None
    return parse(output)


def prepare(p):
    if p.exos_log:
        p.holder["exos_log_history"] = p.parameters["source"]
    elif p.query != "switch":
        p.holder["exos_model"] = True


def firmware(p):
    if p.exos_log:
        p.labels.update(p.holder.get("exos_log_firmware", {}))


def read_failed(p, status, failure):
    if p.exos_log and status == "truncated":
        status = "incomplete"
    if (p.normalized == "exos" and p.query in _EXOS_TRACEROUTE_QUERIES
            and failure["error_code"] == "timeout"):
        failure["error"] = _EXOS_TRACEROUTE_TIMEOUT
    return status


def vendor_text(engine, p, mask_log_values):
    if p.normalized == "exos" and p.query in {"radius", "tacacs", "accounts", "netlogin", "netlogin_port", "management", "snmp_targets"}:
        p.output, p.management_complete = read_exos_services.service_output(
            p.output, mask_log_values=mask_log_values)
    if p.exos_log or p.exos_buffer_log:
        p.exos_log_refused = engine._cli_refused(p.normalized, p.output, command=p.command)
        p.exos_state = engine.normalization.output_status(p.output, rc=p.rc, profile=p.normalized, command=p.command)
        if p.exos_buffer_log and p.exos_state == "truncated":
            p.labels["status"] = "incomplete"


def masked_text(p):
    if p.exos_log:
        if p.rc not in (0, None) or p.exos_log_refused:
            denied = p.exos_state == "permission_denied"
            return {
                "ok": False, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
                "transport": p.transport, "rc": p.rc, "complete": False,
                "status": "permission_denied" if denied else "incomplete",
                "error_code": "permission_denied" if denied else "device_cli_error",
                "error": "The Switch Engine log read was refused or failed",
            }
        p.cleaned, coverage = log_exos.exos_log_history(
            p.cleaned, p.parameters, p.exos_state,
            clock=p.holder.get("exos_log_clock"), oldest=p.holder.get("exos_log_oldest"))
        p.labels.update(log_history=coverage, status=coverage["status"])


def capture_state(p):
    if p.exos_log and not p.labels["log_history"]["complete"]:
        p.page["complete"] = False
    if p.exos_buffer_log and p.labels.get("status") == "incomplete":
        p.page["complete"] = False
        p.capture_state = "incomplete"


def answered(result, state, body):
    # EXOS answered and refused the command (rc 250, `Error: ...`); the transport worked.
    # Same status as the other CLI refusals that are no permission or unsupported command.
    return (state == "transport_error" and result["platform"] == "exos" and not result["ok"]
            and result.get("error_code") == "device_cli_error" and bool(body.strip()))
