"""Fortinet diagnostic entry points. The caller supplies per-operation Helper bindings."""

from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
import hashlib
import json
import re
import time
from typing import Any

from netops_core import api
from netops_core.host import HelperHost
from netops_core.transport_read import sending
from netops_core.transport_session import SessionError

from ..disclosure import config_fortiadc
from ..disclosure.sanitize_forti import redact_operational_credentials
from ..identity.dialog import FORTINET_MAX_PAGES, _FortinetOutput
from . import adc_monitoring, fortiadc_diagnostics, fortios_diagnostics as diagnostics


@dataclass(frozen=True)
class ShellServices:
    read_timeout: Callable
    charge_command: Callable
    cost_exceeded: type[Exception]
    pty_body: Callable
    cli_refused: Callable


@dataclass(frozen=True)
class DiagnosticServices:
    """Bind the role's lock and reader context factories to the current target."""
    host: HelperHost
    recipes: diagnostics.Diagnostics
    shell: ShellServices
    locked: Callable
    operation: Callable
    transport_cause: Callable
    transport_failure: Callable
    diagnostic_reason: Callable
    firmware_fields: Callable
    config_firmware_fields: Callable
    digest_text: Callable
    redact_device_log: Callable
    pseudonymize: Callable
    strip_terminal_controls: Callable
    read_deadline: Callable = nullcontext
    started: float | None = None

    @staticmethod
    def finish_state_read(profile, recipe, started, result):
        """Check again after processing the reply and closing the audited operation."""
        if (profile == "fortiadc" and recipe in fortiadc_diagnostics.STATE_RECIPES
                and time.monotonic() >= started + fortiadc_diagnostics.STATE_CALL_SECONDS):
            # Keep source metadata, but discard the selection just as for a timeout during the read.
            empty = {"loaded_records": 0, "matched_records": None, "returned_records": 0, "returned_bytes": 0,
                     "count_truncated": False, "truncated": False, "header_only": False,
                     "selected_sha256": hashlib.sha256(b"").hexdigest()}
            return {**result, "ok": False, "complete": False, "state": "incomplete", "deadline_reached": True,
                    "records": [], "untrusted_device_output": "",
                    **{key: value for key, value in empty.items() if key in result}}
        return result


class _FortiosDiagnosticShell:
    def __init__(self, session, platform="fortinet", answer_refusal_raises=True, *, services: ShellServices):
        self.services = services
        self.session = session
        self.platform = platform
        self.answer_refusal_raises = answer_refusal_raises
        marker = getattr(session, "_last_prompt", None)
        if marker is None:
            _, login = session.expect([b"# ", b"$ "], self.services.read_timeout(15))
            marker = login.splitlines()[-1]
            session.discard(login)
        marker = marker.rstrip() + b" "
        if not re.fullmatch(self._role() + rb"[A-Za-z0-9_.+-]+(?: \([A-Za-z0-9_.+-]+\)|\((?:Primary|Secondary)\))? [#$] ", marker):
            raise ValueError("the diagnostic session prompt cannot be verified")
        self.prompt = marker
        self.ready = True

    def _role(self):
        return rb"(?:\((?:P|S|M|I)\) )?" if self.platform == "fortiadc" else b""

    def _expect_prompt(self, command, timeout, *, navigate=False, page=False):
        pattern = getattr(self.session, "_prompt_pattern", None)
        if pattern is None:
            _, raw = self.session.expect([b"# ", b"$ "] if navigate else [self.prompt], timeout)
            return raw, raw.splitlines()[-1] if navigate else self.prompt
        output = _FortinetOutput(
            pattern, command=command.encode("utf-8"), previous=self.session._last_prompt,
            exact_prompt=self.session._expected_prompt(command, navigate), keep_refusal=True,
        )
        try:
            self.session._alive(reading=True)
            match = self.session._read_output(
                output, time.monotonic() + timeout, timeout, self.session.max_transcript_bytes,
                FORTINET_MAX_PAGES if page else None,
            )
        except SessionError:
            self.session.close()
            raise
        self.session._accept_prompt(match)
        return bytes(output.output) + match[0], match[0]

    def exec_text(self, command, timeout):
        initial = getattr(self.session, "_last_prompt", self.prompt).decode("ascii")
        with sending(self.services.charge_command):
            self.session.send(command)
        try:
            raw, marker = self._expect_prompt(command, timeout, page=True)
        except Exception:
            self.session.close()
            raise
        body = raw.removesuffix(marker).decode("utf-8", "replace").replace("\r\n", "\n")
        if getattr(self.session, "_prompt_pattern", None) is not None:
            return body
        echo, _, remaining = body.partition("\n")
        return remaining if echo.rstrip("\r") in (command, initial + command) else body

    def _answer(self, command, timeout):
        raw, marker = self._expect_prompt(command, timeout)
        self.ready = True
        text = self.services.pty_body(raw, self._echo(command), marker)
        if self.answer_refusal_raises and self.services.cli_refused(self.platform, text):
            raise diagnostics.StepRefused(text)
        return text

    def _echo(self, command):
        return command if getattr(self.session, "_prompt_pattern", None) is None else ""

    def command(self, command, timeout=10):
        timeout = self.services.read_timeout(timeout)
        self.ready = False
        try:
            with sending(self.services.charge_command):
                self.session.send(command)
        except SessionError:
            self.session.close()
            raise
        return self._answer(command, timeout)

    def navigate(self, command):
        start_context = getattr(self.session, "context", None)
        timeout = self.services.read_timeout(10)
        with sending(self.services.charge_command):
            self.session.send(command)
        try:
            raw, marker = self._expect_prompt(command, timeout, navigate=True)
        except SessionError:
            self.session.close()
            raise
        if not re.fullmatch(self._role() + rb"[A-Za-z0-9_.+-]+(?: \([A-Za-z0-9_.+-]+\)|\((?:Primary|Secondary)\))? [#$][ \t]*", marker):
            self.session.close()
            raise ValueError("the diagnostic context prompt cannot be verified")
        text = self.services.pty_body(raw, self._echo(command), marker)
        if self.services.cli_refused(self.platform, text):
            if getattr(self.session, "context", None) != start_context:
                self.session.close()
                raise ValueError("the diagnostic context prompt cannot be verified")
            raise ValueError("the device refused the diagnostic context")
        self.prompt = marker.rstrip() + b" "
        return text

    def leave(self, initial):
        try:
            self.navigate("end")
            if self.prompt == initial:
                return
        except (ValueError, TimeoutError, SessionError, self.services.cost_exceeded):
            pass
        # A later read must never run after the verified context was lost.
        self.session.close()

    def listen(self, timeout):
        return self._answer("", timeout)

    def interrupt(self):
        self.ready = False
        self.session.interrupt()


def fortios_diagnostics(auth, recipe: str, address: str, interface: str,
                        count: int = 3, timeout: int | None = None, max_bytes: int = 16000, vdom: str | None = None,
                        health_check: str | None = None,
                        source_address: str | None = None, source_port: int | None = None,
                        destination_port: int | None = None, protocol: int | None = None,
                        since: str | None = None, until: str | None = None, log_category: str | None = None,
                        log_subtype: str | None = None, log_action: str | None = None,
                        policy_id: int | None = None, sniffer_filter: str | None = None,
                        start_line: int | None = None, real_server: str | None = None, *,
                        services: DiagnosticServices) -> dict[str, Any]:
    if real_server is not None and (auth.ssh_platform != "fortiadc"
                                    or not fortiadc_diagnostics.valid_real_server(recipe, real_server)):
        raise ValueError(fortiadc_diagnostics.REAL_SERVER_HINT)
    if timeout is None:
        timeout = 10
        if auth.ssh_platform == "fortiadc" and recipe == "ntp_status":
            timeout = adc_monitoring.NTP_TIMEOUT
    fortios_filters = {"log_category": log_category, "log_subtype": log_subtype, "log_action": log_action,
           "policy_id": policy_id, "sniffer_filter": sniffer_filter}
    if auth.ssh_platform == "fortiadc" and any(value is not None for value in fortios_filters.values()):
        raise ValueError("log_category, log_subtype, log_action, policy_id and sniffer_filter apply only to a "
                         "FortiOS target")
    if auth.ssh_platform == "fortiadc":
        if recipe in adc_monitoring.RECIPES:
            if any(value is not None for value in (vdom, health_check, source_address, source_port,
                                                   destination_port, protocol, since, until, start_line)):
                raise ValueError("FortiADC monitoring reads do not accept filters")
            return _fortiadc_monitoring(services, auth, recipe, address, interface, count, timeout, max_bytes)
        if recipe == fortiadc_diagnostics.PACKET_CAPTURE:  # adc objects ADC-firewall routing
            if any(value is not None for value in (vdom, health_check, source_port, protocol, since, until,
                                                   start_line)):
                raise ValueError("packet_capture takes only address, source_address and destination_port filters")
            return _fortiadc_capture(services, auth, address, interface, count, timeout, max_bytes, source_address,
                                     destination_port)
        if any(value is not None for value in (source_port, destination_port, protocol)):
            raise ValueError("a TCP or UDP tuple applies only to a FortiOS target")
        if recipe in fortiadc_diagnostics.RECIPES or recipe in fortiadc_diagnostics.STATE_RECIPES:
            if health_check is not None:
                raise ValueError("health_check applies only to the FortiADC health_check_verify diagnostic")
            return _fortiadc_logs(
                services, auth, recipe, address, interface, count, timeout, max_bytes, vdom, since, until,
                source_address=source_address, start_line=start_line, real_server=real_server,
            )
        if start_line is not None:
            raise ValueError("start_line applies only to the FortiADC log recipes")
        diagnostics.log_window(recipe, since, until)
        return _fortiadc_diagnostics(services, auth, recipe, address, interface, count, timeout, max_bytes, vdom, health_check,
                                     source_address=source_address)
    if start_line is not None:
        raise ValueError("start_line applies only to the FortiADC log recipes")
    if health_check is not None:
        raise ValueError("health_check applies only to a FortiADC target")
    services.recipes.validate(recipe, address, interface, count, timeout, max_bytes, vdom,
                         source_address=source_address, source_port=source_port,
                         destination_port=destination_port, protocol=protocol, **fortios_filters)
    window = diagnostics.log_window(recipe, since, until)
    services.recipes.authorize(auth, recipe, address, interface, vdom, source_address=source_address,
                          destination_port=destination_port)
    support: list[dict[str, Any]] = []  # firmware_support of the run: filled once the identity is read
    with services.locked():
        try:
            with services.operation() as reader:
                session = reader.session("fortinet", capture_max_bytes=131072)
                shell = _FortiosDiagnosticShell(session, services=services.shell)
                raw, timed_out, identity, domain = services.recipes.run(
                    shell, recipe, address, interface, count, timeout, vdom,
                    source_address=source_address, source_port=source_port,
                    destination_port=destination_port, protocol=protocol, window=window, support=support,
                    close_with_operation=True, reconnect=lambda: reader.cleanup_shell("fortinet"), **fortios_filters)
        except diagnostics.SourceNotLocal as error:
            return {"ok": False, "target": auth.alias, "recipe": recipe, "error_code": "source_not_local",
                    "error": str(error)}
        except Exception as error:
            if isinstance(error, diagnostics.UnsupportedPlatform):
                raise api.UnsupportedPlatform(*error.args) from None
            if isinstance(error, (diagnostics.ScopeRefused,
                                  diagnostics.OptionRefused, diagnostics.PermissionRefused)):
                raise
            if isinstance(error, diagnostics.RestoreUnverified):
                check = {"flow": "'diagnose debug info' and 'diagnose debug flow filter' on the device; if debug "
                                 "output is enabled or a filter is set, run 'diagnose debug disable', 'diagnose "
                                 "debug flow trace stop' and 'diagnose debug flow filter clear'",
                         "sessions": "'diagnose sys session filter' on the device; if a filter is set, run "
                                     "'diagnose sys session filter clear'",
                         "logs": "'execute log filter dump' on the device",
                         "speedtest": "'diagnose traffictest show' on the device",
                         }.get(recipe, "'execute " + recipe + "6" * (":" in address) + "-options view-settings' on "
                                       "the device")
                if recipe == diagnostics.SPEEDTEST and error.speedtest_previous is not None:
                    previous = ", ".join(f"{name}={value!r}" for name, value in error.speedtest_previous.items())
                    check += ". The previous settings were " + previous
                raise ValueError("bounded FortiOS diagnostic failed; the session was closed and the diagnostic "
                                 "state restoration could not be verified: check " + check) from None
            # A transport failure that escapes the recipe left no diagnostic state behind, or its
            # restoration was verified; otherwise RestoreUnverified above names the check.
            code = services.transport_cause(error)
            if code is None:
                # Preserve the fixed reason for a recipe refusal.
                reason = services.diagnostic_reason(error, diagnostics)
                raise ValueError("bounded FortiOS diagnostic failed" + (": " + reason if reason else "") +
                                 "; the session was closed") from None
            return services.transport_failure(auth, recipe, code)
    if not support:  # the recipe reports it once the identity is read; otherwise derive it from that identity
        probe = recipe in diagnostics.PROBE_RECIPES
        support.append(services.recipes.firmware_support(
            identity, recipe, tuple_given=source_address is not None and not probe and not diagnostics.session_partial(
                recipe, source_address, source_port, destination_port, protocol, policy_id),
            prefix_given=recipe in ("sessions", "flow") and any(
                isinstance(value, str) and "/" in value for value in (address, source_address)),
            address=address, source_given=probe and source_address is not None,
            filter_part=diagnostics.filter_part(
                recipe, interface, log_category=log_category, sniffer_filter=sniffer_filter, policy_id=policy_id,
                partial=diagnostics.session_partial(recipe, source_address, source_port, destination_port,
                                                    protocol, policy_id))))
    if recipe == "logs":
        text = services.redact_device_log(raw["output"], auth, platform="fortinet")
        text = services.pseudonymize(text, auth, "fortinet")
        page = text.encode("utf-8")[:max_bytes].decode("utf-8", "ignore")
        return {"ok": raw["state"] in {"ok", "empty"}, "target": auth.alias, "recipe": recipe, "vdom": domain,
                "identity": identity, "deadline_reached": timed_out, "cleanup": "verified",
                "log_state": raw["state"],
                "filter_applied": {key: services.host.sanitize.redact(value, auth.secrets) for key, value in raw["filter"].items()},
                "filter_source": ("set by this call in its own SSH session (category, fields, view-lines); "
                                  "the session-local filter was discarded on close" if log_category is not None else
                                  "device current filter as read; not set by type, target or time"),
                "coverage": ("loaded batch only, of the part of the log the device had searched"
                             if log_category is not None else "loaded batch only, current category only"),
                "searched_percent": raw.get("searched_percent"),
                "window": window, "found": raw["found"], "loaded": raw["loaded"], "matched": raw["matched"],
                "returned": raw["returned"], "time_range": raw["time_range"],
                "content_sha256": services.digest_text(text), "returned_bytes": len(page.encode("utf-8")),
                "truncated": raw["truncated"] or page != text, **services.firmware_fields(support[0]),
                "untrusted_device_output": page}
    # Cut to max_bytes below: the floor must hold in every prefix (verification). The session
    # projection keeps only numbers, addresses and fixed words of the redacted text.
    cleaned = services.host.sanitize.redact(raw, auth.secrets, cut_bytes=max_bytes)
    extra = {}
    omitted = False
    ok = True
    if recipe == diagnostics.SPEEDTEST:
        measurement = None if timed_out else diagnostics.speedtest_result(
            services.strip_terminal_controls(cleaned), address, source_address, destination_port)
        ok = measurement is not None
        extra = {
            "speedtest": {"protocol": "tcp", "requested_seconds": diagnostics.SPEEDTEST_SECONDS,
                          "target_bits_per_second": diagnostics.SPEEDTEST_KBPS * 1000, "measurement": measurement},
            "termination_verified": ok,
            **({"error_code": "timeout" if timed_out else "speedtest_result_unverified"} if not ok else {}),
        }
    if recipe == "sessions":
        cleaned, complete, dropped = diagnostics.session_projection(cleaned, count)
        extra = {"complete": complete, "sessions_omitted": dropped}
        omitted = dropped > 0
    if recipe == "flow":
        selector = diagnostics.flow_filter(address, source_address, source_port, destination_port, protocol)
        packets, lines = diagnostics.flow_trace(cleaned)
        if packets:
            extra = {"trace_state": "captured",
                     "trace_summary": "the device traced " + str(packets) + " packet" + "s" * (packets > 1) +
                                      " (" + str(lines) + " trace line" + "s" * (lines > 1) + ") for the flow filter "
                                      + selector + " within the " + str(timeout) + " s window"}
        else:
            other = len(cleaned.encode("utf-8")) if cleaned.strip() else 0
            if source_address is None:
                start = "that ICMP to or from this address is sent while the call runs."
            else:
                start = ("that a new connection with exactly this tuple starts during the call: flow debug shows "
                         "only packets that the CPU processes, not those of a session offloaded to the network "
                         "processor, and a client usually opens a new connection from a new source port, so send "
                         "it from the filtered source port. ICMP is not offloaded, so a flow call without a tuple "
                         "for ICMP to this address can check the path.")
            extra = {"trace_state": "empty",
                     "trace_summary": "no packet was traced for the flow filter " + selector + " during the "
                                      + str(timeout) + " s window"
                                      + ("; the device returned " + str(other) + " bytes without a packet trace "
                                         "line" if other else "") + ". "
                                      "An empty trace shows neither that the traffic passes nor that it is blocked. "
                                      "Check that the filter matches the real connection (addresses, ports, "
                                      "protocol), that this traffic passes through this FortiGate while the call "
                                      "runs, and " + start}
    data = cleaned.encode("utf-8")
    returned = cleaned.encode("utf-8")[:max_bytes].decode("utf-8", "ignore")
    return {"ok": ok, "target": auth.alias, "recipe": recipe, "vdom": domain,
            "content_sha256": services.digest_text(cleaned),
            "identity": identity, "deadline_reached": timed_out,
            "cleanup": "verified", "total_bytes": len(data), "returned_bytes": len(returned.encode("utf-8")),
            "truncated": omitted or returned != cleaned, **extra, **services.firmware_fields(support[0]),
            "untrusted_device_output": returned}


def _fortiadc_logs(services, auth, recipe, address, interface, count, timeout, max_bytes, vdom, since, until,
                   source_address=None, start_line=None, real_server=None):
    from . import fortios_diagnostics
    from . import fortiadc_diagnostics as diagnostics
    if vdom is not None:
        raise ValueError(f"{recipe} does not accept a VDOM parameter")
    diagnostics.validate(recipe, address, interface, count, timeout, max_bytes, source_address=source_address,
                         valid_log_stamp=fortios_diagnostics.valid_log_stamp, since=since, until=until,
                         start_line=start_line, real_server=real_server)
    diagnostics.authorize(auth, recipe, address, source_address=source_address,
                          enrolled_lookup=services.host.read_policy.enrolled_lookup)
    state_read = recipe in diagnostics.STATE_RECIPES
    result = None
    if state_read:
        started = services.started if services.started is not None else time.monotonic()
        deadline = started + diagnostics.STATE_CALL_SECONDS
        read_end = deadline - diagnostics.STATE_CLEANUP_SECONDS
    with services.locked(), services.read_deadline(deadline) if state_read else nullcontext():
        try:
            with services.operation() as reader:
                with services.read_deadline(read_end) if state_read else nullcontext():
                    if state_read:
                        diagnostics._remaining(read_end)
                    session = reader.session("fortiadc", capture_max_bytes=16384)
                    shell = _FortiosDiagnosticShell(session, "fortiadc", answer_refusal_raises=False,
                                                    services=services.shell)
                if state_read:
                    result = diagnostics.run_state_list(
                        shell, recipe, address, count, timeout, source_address=source_address,
                        real_server=real_server, deadline=deadline,
                        verify_identity=config_fortiadc.verify_identity,
                        reconnect=lambda: reader.cleanup_shell("fortiadc"),
                    )
                else:
                    result = diagnostics.run(
                        shell, count, timeout, recipe=recipe, start_line=start_line or 0,
                        since=since, until=until, virtual_server=address, source_address=source_address,
                        verify_identity=config_fortiadc.verify_identity,
                        reconnect=lambda: reader.cleanup_shell("fortiadc"),
                    )
        except Exception as error:
            code = services.transport_cause(error)
            # A remote connection timeout can be reported while the local budget is still intact.
            if state_read and (isinstance(error, TimeoutError) or time.monotonic() >= read_end
                               or (real_server is not None and code == "timeout")):
                failure = services.transport_failure(auth, recipe, code or "timeout", platform="fortiadc")
                return {**failure, "state": "incomplete", "complete": False, "deadline_reached": True,
                        "cleanup": result["cleanup"] if result is not None else "not_required", "records": []}
            if code is None:
                raise ValueError(f"bounded FortiADC {recipe} read failed; the session was closed") from None
            return services.transport_failure(auth, recipe, code, platform="fortiadc")

    raw_text = result["raw_output"]
    log_read = recipe in diagnostics.RECIPES
    text = services.redact_device_log(raw_text, auth, platform="fortiadc") if log_read else services.host.sanitize.redact(raw_text, auth.secrets)
    total = text.encode("utf-8")
    state = result["state"]
    returned_records = result["returned_records"]
    next_start_line = result.get("next_start_line")
    if recipe == "admin_event_logs":
        # Each sanitized line is one device record. Fit whole records after redaction so that
        # the textual output, structured records and continuation all describe the same rows.
        lines = [services.redact_device_log(line, auth, platform="fortiadc")
                 for line in result["output"].split("\n")] if returned_records else []
        selected = "\n".join(lines)
        used_bytes = 0
        returned_records = 0
        for line in lines:
            record_bytes = len(line.encode("utf-8")) + (1 if returned_records else 0)
            if used_bytes + record_bytes > max_bytes:
                break
            used_bytes += record_bytes
            returned_records += 1
        returned = "\n".join(lines[:returned_records])
        byte_truncated = returned_records < len(lines)
        if byte_truncated:
            state = "more_pages"
            offsets = result["admin_records"]
            next_start_line = offsets[returned_records - 1][0] + 1 if returned_records else offsets[0][0]
            if next_start_line > diagnostics.MAX_START_LINE:
                next_start_line = None
    else:
        # Cut to max_bytes below: the floor must hold in every prefix (verification).
        selected = (services.redact_device_log(result["output"], auth, platform="fortiadc") if log_read
                    else services.host.sanitize.redact(result["output"], auth.secrets, cut_bytes=max_bytes))
        returned = selected.encode("utf-8")[:max_bytes].decode("utf-8", "ignore")
        byte_truncated = returned != selected
        if byte_truncated:
            state = "incomplete"
            if real_server is not None:
                # A clipped row cannot be validated against its structured counterpart.
                returned, returned_records = "", 0
    cleanup = result["cleanup"]
    timed_out = result["timed_out"]
    ok = state in ("data", "more_pages") and cleanup == "verified" and not timed_out
    complete = ok and state == "data"
    if recipe in diagnostics.STATE_RECIPES:
        selectors = " and client source_address" if source_address is not None else ""
        if real_server is not None:
            selectors += " and exact real_server"
        scope = "current {} table for this virtual server{} only; no global completeness".format(
            diagnostics.STATE_RECIPES[recipe], selectors)
    else:
        scope = "current {}/{} display page; filters apply within this page".format(*diagnostics.RECIPES[recipe])
        if state == "more_pages":
            scope += "; additional pages are not included"
    answer = {
        "ok": ok,
        "target": auth.alias,
        "platform": "fortiadc",
        "recipe": recipe,
        "start_line": start_line or 0,
        "scope": scope,
        "identity": list(result["identity"]),
        "state": state,
        "cleanup": cleanup,
        "deadline_reached": timed_out,
        "complete": complete,
        "loaded_records": result["loaded_records"],
        "returned_records": returned_records,
        "count_truncated": result["count_truncated"],
        "truncated": result["count_truncated"] or byte_truncated or state == "more_pages",
        "total_bytes": len(total),
        "returned_bytes": len(returned.encode("utf-8")),
        "line_count": len(text.splitlines()),
        "content_sha256": services.digest_text(text),
        "selected_sha256": services.digest_text(selected),
        "unrecognized_body": result["unrecognized_body"],
        **services.firmware_fields(config_fortiadc.firmware_support(tuple(result["identity"]),
                                                            "fortios_diagnostics " + recipe + " for FortiADC")),
        "untrusted_device_output": returned,
    }
    if recipe in diagnostics.STATE_RECIPES:
        answer["virtual_server"] = result["virtual_server"]
        answer["header_only"] = result["header_only"]
        answer["source_address"] = result["source_address"]
        answer["filter_mismatch"] = result["filter_mismatch"]
        if real_server is not None:
            answer["real_server"] = services.host.sanitize.redact(real_server, auth.secrets)
            answer["matched_records"] = result["matched_records"]
        # the parsed columns of the returned rows (device text, redacted like the output); only for a
        # complete answer, so a row never appears without the text it was parsed from.
        answer["records"] = [{key: services.host.sanitize.redact(value, auth.secrets) if isinstance(value, str) else value
                              for key, value in row.items()} for row in result["records"]] if complete else []
    else:
        answer["next_start_line"] = next_start_line if state == "more_pages" else None
        answer["since"] = since
        answer["until"] = until
        if recipe == "admin_event_logs":
            answer["records"] = [{key: services.host.sanitize.redact(value, auth.secrets) for key, value in record.items()}
                                 for _, record in result["admin_records"][:returned_records]]
        if recipe in diagnostics.VS_LOG_RECIPES:
            answer["virtual_server"] = address or None
            answer["source_address"] = source_address
    return services.finish_state_read("fortiadc", recipe, started, answer) if state_read else answer


def _fortiadc_monitoring(services, auth, recipe, address, interface, count, timeout, max_bytes):
    if (recipe not in adc_monitoring.RECIPES or address != "" or interface != ""
            or type(count) is not int or count != 3
            or type(timeout) is not int or not 1 <= timeout <= (adc_monitoring.NTP_TIMEOUT if recipe == "ntp_status" else 10)
            or type(max_bytes) is not int or not 1000 <= max_bytes <= 16384):
        raise ValueError("invalid bounded FortiADC monitoring read")
    auth.require_ssh_query("fortiadc", "system_status")
    if recipe not in auth.read_inventory.get("diagnostic_recipes", ()):
        raise ValueError("diagnostic recipe is not enrolled for this target")
    with services.locked():
        try:
            with services.operation() as reader:
                session = reader.session("fortiadc", capture_max_bytes=65536)
                result = adc_monitoring.run(
                    _FortiosDiagnosticShell(session, "fortiadc", answer_refusal_raises=False, services=services.shell), recipe, timeout,
                    helper_login=auth.login, verify_identity=config_fortiadc.verify_identity,
                    diagnose_refused=fortiadc_diagnostics.diagnose_refused,
                    safe_text=adc_monitoring.build_safe_text(
                        services.host.sanitize.LOG_CLI_VALUE, services.host.sanitize.mask_log_values,
                        lambda text: redact_operational_credentials(text, sanitize=services.host.sanitize)))
        except Exception as error:
            code = services.transport_cause(error)
            if code is None:
                raise ValueError("bounded FortiADC monitoring read failed; the session was closed") from None
            return services.transport_failure(auth, recipe, code, platform="fortiadc")
    # cut_bytes makes redact protect the output prefix. The caller still applies the byte limit.
    text = services.host.sanitize.redact(result["raw"], auth.secrets, cut_bytes=max_bytes)
    data = text.encode("utf-8")
    returned = data[:max_bytes].decode("utf-8", "ignore")
    truncated = len(data) > max_bytes
    state = "incomplete" if truncated else result["state"]
    answer = {"ok": state == "data", "target": auth.alias, "platform": "fortiadc", "recipe": recipe,
              "state": state, "complete": state == "data", "cleanup": "not_required",
              "identity": list(result["identity"]), "count_applied": False,
              "content_sha256": services.digest_text(text), "total_bytes": len(data),
              "returned_bytes": len(returned.encode("utf-8")), "truncated": truncated,
              "untrusted_device_output": returned,
              **services.config_firmware_fields(config_fortiadc, result["identity"],
                                                function="fortios_diagnostics " + recipe + " for FortiADC")}
    if state == "permission_denied" and recipe == adc_monitoring.ADMIN_SESSIONS:
        answer.update(error_code="permission_denied", reason="diagnose_not_permitted",
                      error="FortiADC administrator SSH sessions require a system administrator account.")
    # Never provide derived values from a clipped response or an unredacted device field.
    if not truncated:
        for field in ("disk", "ntp", adc_monitoring.ADMIN_SESSIONS):
            if field in result:
                try:
                    answer[field] = json.loads(services.host.sanitize.redact(json.dumps(result[field]), auth.secrets))
                except json.JSONDecodeError:
                    answer.update(ok=False, state="incomplete", complete=False)
    return answer


def _fortiadc_capture(services, auth, address, interface, count, timeout, max_bytes, source_address, port):
    """adc objects ADC-firewall routing: one bounded packet capture with a fixed host/port filter; no device state is left behind."""
    from . import fortiadc_diagnostics as diagnostics
    recipe = diagnostics.PACKET_CAPTURE
    diagnostics.validate_capture(address, interface, count, timeout, max_bytes, source_address, port,
                                 validate_inventory_item=services.host.read_policy.validate_inventory_item)
    diagnostics.authorize_capture(auth, address, interface, source_address,
                                  enrolled_lookup=services.host.read_policy.enrolled_lookup)
    with services.locked():
        try:
            with services.operation() as reader:
                session = reader.session("fortiadc", capture_max_bytes=65536)
                shell = _FortiosDiagnosticShell(session, "fortiadc", answer_refusal_raises=False, services=services.shell)
                result = diagnostics.run_capture(shell, interface, address, count, timeout,
                                                 source_address=source_address, port=port,
                                                 verify_identity=config_fortiadc.verify_identity)
        except Exception as error:
            code = services.transport_cause(error)
            if code is None:
                raise ValueError("bounded FortiADC packet capture failed; the session was closed") from None
            return services.transport_failure(auth, recipe, code, platform="fortiadc")
    state = result["state"]
    text = services.host.sanitize.redact(result["raw_output"], auth.secrets, cut_bytes=max_bytes)  # cut below (verification)
    returned = text.encode("utf-8")[:max_bytes].decode("utf-8", "ignore")
    truncated = returned != text
    if truncated and state in ("count_reached", "deadline_reached"):
        state = "incomplete"
    captured = state in ("count_reached", "deadline_reached")
    answer = {
        "ok": captured, "target": auth.alias, "platform": "fortiadc", "recipe": recipe,
        "interface": interface, "filter": result["filter"], "count_requested": count, "state": state,
        "deadline_reached": result["timed_out"], "complete": captured, "cleanup": "not_required",
        "packets_returned": len(result["packets"]) if captured else 0,
        "discarded_lines": result["discarded_lines"],
        "device_received": result["received"], "device_dropped": result["dropped"],
        "identity": list(result["identity"]), "unrecognized_body": result["unrecognized_body"],
        "content_sha256": services.digest_text(text), "total_bytes": len(text.encode("utf-8")),
        "returned_bytes": len(returned.encode("utf-8")), "truncated": truncated,
        "records": [{key: services.host.sanitize.redact(value, auth.secrets) if isinstance(value, str) else value
                     for key, value in row.items()} for row in result["records"]] if captured else [],
        **services.firmware_fields(config_fortiadc.firmware_support(tuple(result["identity"]),
                                                            "fortios_diagnostics packet_capture for FortiADC")),
        "untrusted_device_output": returned,
    }
    if state == "permission_denied":
        answer.update(error_code="permission_denied", reason="diagnose_not_permitted",
                      error=diagnostics.CAPTURE_NOT_PERMITTED)
    if "capture_summary" in result:
        answer["capture_summary"] = result["capture_summary"]
    elif state == "deadline_reached" and not result["packets"]:
        answer["capture_summary"] = ("no packet matched the filter " + result["filter"] + " on " + interface +
                                     " within " + str(timeout) + " s; an empty capture shows neither that the "
                                     "traffic passes nor that it is blocked")
    return answer


def _fortiadc_diagnostics(services, auth, recipe, address, interface, count, timeout, max_bytes, vdom, health_check,
                          *, source_address=None):
    try:
        services.recipes.adc_validate(recipe, address, interface, count, timeout, max_bytes, vdom, health_check,
                             source_address=source_address)
    except diagnostics.UnsupportedPlatform as error:
        raise api.UnsupportedPlatform(*error.args) from None
    diagnostics.adc_authorize(auth, recipe, address, health_check, interface=interface, source_address=source_address)
    source_selected = bool(interface) or source_address is not None
    with services.locked():
        try:
            with services.operation() as reader:
                session = reader.session("fortiadc", capture_max_bytes=131072)
                shell = _FortiosDiagnosticShell(session, "fortiadc", services=services.shell)
                raw, timed_out, identity = services.recipes.adc_run(shell, recipe, address, timeout, count, health_check,
                                                               interface=interface, source_address=source_address)
        except (diagnostics.SourceNotLocal, diagnostics.PermissionRefused, diagnostics.OptionRefused,
                diagnostics.RestoreUnverified) as error:
            codes = {diagnostics.SourceNotLocal: "source_not_local", diagnostics.PermissionRefused: "permission_denied",
                     diagnostics.OptionRefused: "option_refused", diagnostics.RestoreUnverified: "cleanup_unverified"}
            return {"ok": False, "target": auth.alias, "platform": "fortiadc", "recipe": recipe,
                    "error_code": codes[type(error)], "error": str(error)}
        except Exception as error:
            code = services.transport_cause(error)
            if code is None:
                raise ValueError("bounded FortiADC diagnostic failed; the session was closed") from None
            return services.transport_failure(auth, recipe, code, platform="fortiadc")
    # Cut to max_bytes below: the floor must hold in every prefix (verification).
    cleaned = services.host.sanitize.redact(raw, auth.secrets, cut_bytes=max_bytes)
    returned = cleaned.encode("utf-8")[:max_bytes].decode("utf-8", "ignore")
    truncated = returned != cleaned
    return {"ok": True, "target": auth.alias, "platform": "fortiadc", "recipe": recipe,
            **({"count_applied": False, "fixed_ping_packets": diagnostics.ADC_PING_PACKETS} if recipe == "ping" else {}),
            **({"health_check": health_check, "count_applied": True} if recipe == "health_check_verify" else {}),
            **({"count_applied": False, "http_requests": 1} if recipe == "http_probe" else {}),
            "content_sha256": services.digest_text(cleaned), "identity": identity,
            "deadline_reached": timed_out, "complete": not timed_out and not truncated,
            "cleanup": "verified" if recipe == "ping" and source_selected else "not_required",
            "total_bytes": len(cleaned.encode("utf-8")),
            "returned_bytes": len(returned.encode("utf-8")), "truncated": truncated,
            **services.firmware_fields(config_fortiadc.firmware_support(
                identity, "fortios_diagnostics " + recipe + (" with a source" if source_selected else "") + " for FortiADC")),
            "untrusted_device_output": returned}
