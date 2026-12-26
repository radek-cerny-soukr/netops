"""Junos parts of the Helper engine: command output, traceroute, configuration capture and the candidate diff.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

from datetime import timedelta
import re
from typing import Any

from netops_core.transport_read import pty_body as _pty_body
from netops_core import session as core_session
from netops_core import ssh as core_ssh
from netops_core.read.config_read import ConfigurationTransportFailed

from . import engine as _engine
from . import progress
from .query_catalog.junos import CONFIG_COMMANDS as JUNOS_CONFIG_COMMANDS, LOG_HISTORY_QUERY, TRACEROUTE_MAX_HOPS
from . import login_pseudonyms, normalization
from .sanitize import redact_device_log


# Three 1 s probes per hop, plus time for SSH and command startup.
_JUNOS_TRACEROUTE_TIMEOUT_SECONDS = 150.0
# Junos `| last 200 | no-more` prints the pager mark of the `last` stage in front of the final line, e.g. "---(more 100%)---  <line>".
_JUNOS_LAST_PAGER_MARK = re.compile(r"(?m)^[ \t]*---\(more 100%\)---[ \t]*\r?\n(?:[ \t]*\r?\n)?|---\(more 100%\)---[ \t]*")


def _is_junos_traceroute(platform: str, command: str) -> bool:
    return platform in {"juniper_junos", "juniper_junos_els"} and command.startswith("traceroute ")


_JUNOS_TRACEROUTE_HOP = re.compile(r"(?m)^[ \t]*(\d{1,2})[ \t]+([^\r\n]+)")
_JUNOS_TRACE_ADDRESS = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
_JUNOS_TRACE_RTT = r"[0-9]+(?:\.[0-9]+)?[ \t]+ms"
_JUNOS_TRACEROUTE_PROBE = re.compile(
    rf"\b(?P<address>{_JUNOS_TRACE_ADDRESS})\b|\b{_JUNOS_TRACE_RTT}\b(?P<marker>[ \t]*!\S*)?"
)
_JUNOS_TRACEROUTE_BANNER = re.compile(
    rf"traceroute to {_JUNOS_TRACE_ADDRESS} \({_JUNOS_TRACE_ADDRESS}\), [0-9]+ hops max, [0-9]+ byte packets"
)
_JUNOS_TRACEROUTE_FULL_HOP = re.compile(
    rf"([0-9]{{1,2}})(?:[ \t]+(?:\*|(?:{_JUNOS_TRACE_ADDRESS}[ \t]+)?"
    rf"{_JUNOS_TRACE_RTT}(?:[ \t]*!(?:[A-Z]|[0-9]+)?)?)){{3}}"
)


def _junos_traceroute_summary(command: str, output: str) -> dict[str, Any] | None:
    hops = _JUNOS_TRACEROUTE_HOP.findall(output)
    if not hops:
        return None
    last_hop, probes = hops[-1]
    target = command.split()[1]
    responder = None
    reached = False
    for probe in _JUNOS_TRACEROUTE_PROBE.finditer(probes):
        if probe["address"] is not None:
            responder = probe["address"]
        elif responder == target and (probe["marker"] or "").strip() in {"", "!"}:
            # A standalone ! is a low reply TTL. !H, !N, etc. are ICMP failure codes.
            reached = True
    return {
        "destination_reached": reached,
        "hop_limit_reached": not reached and int(last_hop) == TRACEROUTE_MAX_HOPS,
        "last_hop": int(last_hop),
        "max_hops": TRACEROUTE_MAX_HOPS,
    }


def _junos_traceroute_rows_complete(output: str) -> bool:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if lines and _JUNOS_TRACEROUTE_BANNER.fullmatch(lines[0]):
        lines = lines[1:]
    return output.endswith("\n") and bool(lines) and all(
        (hop := _JUNOS_TRACEROUTE_FULL_HOP.fullmatch(line)) is not None and int(hop[1]) == index
        for index, line in enumerate(lines, 1)
    )


def _junos_count_matches(auth, profile, query, expected, *, pattern="[[:graph:]]"):
    command = _engine.READ_QUERIES[profile][query].command.removesuffix(" | no-more")
    try:
        rc, count = _engine.read_from_device(auth, profile, command + f' | match "{pattern}" | count | no-more')
    except Exception:
        return False
    return rc == 0 and count.strip() == f"Count: {expected} lines"


def _junos_counter_count_matches(auth, profile, query, output):
    # Ignore blank lines so CLI formatting and transport whitespace agree.
    return _junos_count_matches(auth, profile, query, sum(bool(line.strip()) for line in output.splitlines()))


def _junos_platform_output(auth, profile, query, output, rc, parameters, clock_read):
    """Return safe query text and snapshot labels, or a fixed error classification."""
    from . import junos_management
    from .switch_dhcp import junos_dhcp_status

    if len(output.encode("utf-8")) > _engine._SSH_CAPTURE_MAX_BYTES:
        return "", {}, "truncated"
    if query == LOG_HISTORY_QUERY:
        output = _JUNOS_LAST_PAGER_MARK.sub("", output)
    state = normalization.output_status(output, rc=rc, profile=profile)
    if normalization.permission_refused(profile, output):
        return "", {}, "permission_denied"
    if _engine._cli_refused(profile, output):
        return "", {}, junos_dhcp_status(query, output) or (state if state == "unsupported" else "device_cli_error")
    if state not in {"ok", "empty"}:
        return "", {}, "device_cli_error" if state == "transport_error" else state
    if state == "empty" and query != LOG_HISTORY_QUERY and not query.endswith("_statistics"):
        return output, {}, None
    if query in JUNOS_CONFIG_COMMANDS:
        try:
            projected = junos_management.json_lines(junos_management.config_projection(query, output))
        except ValueError:
            return "", {}, "unparsed"
        return _engine._redact_output(projected, auth), {}, None
    if query == LOG_HISTORY_QUERY:
        try:
            if not clock_read or not clock_read.get("ok"):
                raise ValueError("missing Junos clock")
            clock, zone = junos_management.device_clock(clock_read["text"])
        except ValueError:
            # Keep the fixed error and withhold the unfiltered log.
            return "", {}, "unparsed"
        date_reference = clock
        clock_verified = True
        if clock.hour == 23 and clock.minute >= 58:
            # A capture near midnight may contain classic log entries from the next day or year.
            # Keep the earlier clock for completeness: the later sample is only for dating entries.
            after = _engine._triage_read(auth, profile, "uptime")
            try:
                later, later_zone = junos_management.device_clock(after["text"] if after.get("ok") else "")
                clock_verified = later_zone == zone and timedelta(0) <= later - clock <= timedelta(minutes=5)
                if clock_verified:
                    date_reference = later
            except ValueError:
                clock_verified = False
        projected, coverage = junos_management.log_history(
            output, parameters, clock, zone, truncated=False,
            date_reference=date_reference, clock_verified=clock_verified)
        projected = redact_device_log(projected, _engine._redaction_secret_forms(auth), platform=profile)
        return login_pseudonyms.pseudonymize(projected, auth, profile), {"log_history": coverage}, None
    if query == "snmp_statistics":
        try:
            counters, extended = junos_management.snmp_counters(output)
        except ValueError:
            return "", {}, "unparsed"
        if not extended and not _junos_counter_count_matches(auth, profile, query, output):
            return "", {}, "unparsed"
        return _engine._redact_output(junos_management.json_lines(counters), auth), {}, None
    if query == "system_users":
        try:
            sessions = junos_management.session_projection(output)
        except ValueError:
            return "", {}, "unparsed"
        return _engine._redact_output(junos_management.json_lines(sessions), auth), {"session_count": len(sessions)}, None
    if query == "dns_lookup":
        if output.strip() == ";; connection timed out; no servers could be reached":
            return "", {}, "dns_timeout"
        if not junos_management.dns_output_complete(output):
            return "", {}, "unparsed"
    state = junos_dhcp_status(query, output)
    if state == "needs_count":
        state = None if _junos_counter_count_matches(auth, profile, query, output) else "unparsed"
    return _engine._redact_output(output, auth), {}, state


def _junos_triage(auth, tool, run, *, total):
    profile = auth.ssh_platform
    auth.require_ssh_query(profile, "version")
    steps = progress.Steps(tool, total=total)

    def read(query, parameters):
        try:
            return _engine.triage_health_read(auth, profile, query, parameters)
        except _engine.PolicyScopeError:
            return {"ok": False, "reason": "permission_denied"}
        finally:
            steps.read(query)

    return _engine._run_triage(auth, run, read, tool, identity_query="version")


_JUNOS_LOGIN_PROMPT = re.compile(rb'(?:\A|\n)([A-Za-z0-9_.-]{1,128}@[A-Za-z0-9_.-]{1,64})> [ \t]*\Z')
_JUNOS_EDIT_FOOTER = re.compile(r'(?:\A|\n)(?:# commit confirmed will be rolled back in [0-9]+ minutes?\n)?\[edit\]\Z')


def _junos_candidate_compare(auth, platform):
    """Read the shared candidate in a separate session without editing or discarding configuration."""
    from .config_junos_adapter import CANDIDATE_COMPARE

    address = _engine._resolve_target_ipv4(auth)[0]
    known = _engine.host_key_line(auth, address, platform)
    with _engine._paced_connection(address, auth.port, platform):
        with core_session.Session(address, auth.port, auth.login, _engine.DeviceCredential(auth), known,
                                  legacy_ssh=auth.legacy_ssh, timeout_seconds=_engine._SSH_LOGIN_TIMEOUT_SECONDS) as session:
            _, login = session.expect([_JUNOS_LOGIN_PROMPT], _engine._SSH_LOGIN_TIMEOUT_SECONDS)
            identity = _JUNOS_LOGIN_PROMPT.search(login).group(1)
            prompts = [re.compile(rb'(?:\A|\n)' + re.escape(identity + mode) + rb' [ \t]*\Z')
                       for mode in (b'>', b'#')]
            session.send('configure')
            mode, entered = session.expect(prompts, _engine._SSH_READ_TIMEOUT_SECONDS)
            if mode != 1 or b'Entering configuration mode' not in entered:
                return 1, ''
            session.send(CANDIDATE_COMPARE)
            mode, answer = session.expect(prompts, _engine._SSH_READ_TIMEOUT_SECONDS)
            if mode != 1:
                return 1, ''
            # A read-only shared editor can exit while another editor's changes are still pending.
            # Never answer a discard prompt: closing this otherwise untouched session is sufficient.
            session.send('exit configuration-mode')
            session.expect(prompts[:1], _engine._SSH_READ_TIMEOUT_SECONDS)
    output = _pty_body(answer, CANDIDATE_COMPARE, identity + b'# ')
    footer = _JUNOS_EDIT_FOOTER.search(output)
    if footer is None:
        raise ValueError('Junos comparison has no configuration prompt context')
    return 0, output[:footer.start()]


def _junos_live_diff(auth, platform, base, other, offset, limit, secret_offset):
    """Compare a rollback or the shared candidate with running and redact the hierarchical output."""
    from . import config_junos_adapter as adapter

    if offset or secret_offset:
        raise ValueError('a live configuration comparison does not have continuation pages')
    try:
        firmware, _ = _engine._ios_identity(auth, platform)
    except ConfigurationTransportFailed as failure:
        return {'ok': False, 'target': auth.alias, 'platform': platform, **_engine._transport_failure(failure.code, auth)}
    candidate = 'candidate' in (base, other)
    command = adapter.comparison_command('candidate' if candidate else base)
    response = {'ok': True, 'target': auth.alias, 'platform': platform, 'view': 'running', 'origin': 'device',
                'base_snapshot': base, 'other_snapshot': other, 'command': command,
                'redaction_profile': adapter.PROFILE, 'hidden_lines_compared': False,
                'firmware': dict(zip(('model', 'version', 'build'), firmware)),
                **_engine._config_firmware_fields(adapter, firmware)}
    missing = []
    try:
        rc, probe = _engine.read_from_device(auth, platform, adapter.VISIBILITY_COMMAND)
        if rc != 0 or type(probe) is not str or _engine._cli_refused(platform, probe) or not adapter.visible(probe):
            missing.append('configuration_not_visible')
        else:
            rc, output = (_junos_candidate_compare(auth, platform) if candidate
                          else _engine.read_from_device(auth, platform, command))
            if rc != 0 or type(output) is not str or _engine._cli_refused(platform, output):
                missing.append('difference_refused')
            else:
                # Junos show | compare treats the candidate as the destination.
                lines, counts = adapter.compare_lines(output, auth.redaction_secrets, reverse=base == 'candidate')
                text = ''.join(line + '\n' for line in lines)
                if len(text.encode('utf-8')) > min(limit, adapter.DIFF_MAX_BYTES):
                    missing.append('difference_too_large')
                else:
                    if counts['unparsed_lines']:
                        missing.append('difference_unparsed')
                    changed = bool(counts['added_lines'] or counts['removed_lines'])
                    response.update(identical=not changed and not counts['unparsed_lines'],
                                    content_changed=changed or bool(counts['unparsed_lines']), **counts,
                                    untrusted_device_output=text)
    except core_ssh.OutputLimitError:
        missing.append('difference_too_large')
    except (core_ssh.SshError, core_session.SessionError, ConfigurationTransportFailed):
        missing.append('difference_transport_failed')
    except ValueError as exc:
        from .configuration import ConfigurationRefusedError
        missing.append('difference_refused' if isinstance(exc, ConfigurationRefusedError) else 'difference_unverified')
    if missing:
        for key in ('identical', 'content_changed', 'untrusted_device_output'):
            response.pop(key, None)
    return {**response, 'comparison_complete': not missing, 'missing': missing}
