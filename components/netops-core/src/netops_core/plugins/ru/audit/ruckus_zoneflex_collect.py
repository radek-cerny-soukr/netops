"""Ruckus ZoneFlex standalone audit over the pinned Core read-only session."""

from __future__ import annotations

import hashlib
import json
import time

from netops_core import hostkey, ssh, tested
from netops_core.api import CollectError
from netops_core.domain_schema import HIDDEN, INCOMPLETE, UNPROVEN, VISIBLE, SectionVisibility
from netops_core.rules import SnapshotMetadata
from netops_core.session import SessionError
from netops_core.ssh_collection import (
    CHANNEL_SSH, EMPTY_SHA256, OUTCOME_FAILED, OUTCOME_OK, Snapshot,
    finished as _finished, moment as _moment, ssh_failure as _ssh_failure, ssh_source as _ssh_source,
)

from ..identity import ruckus_zoneflex_ssh
from . import l1_ruckus, l1_ruckus_zoneflex as zoneflex

ADAPTER = "ruckus-zoneflex-standalone"
TESTED_BUILDS = (("7055", "104.0.0.0.1347"),)
SNMP_LEGACY = ("legacy_enabled", "ro_present", "rw_present", "contact", "location")
SNMP_V3 = ("v3_enabled", "v3_auth_priv")


def _reason(error):
    if isinstance(error, hostkey.HostKeyError) or getattr(error, "code", None) == "host_key_mismatch":
        return "host-key-pin"
    if getattr(error, "code", None) in ("credential_refused", "invalid_credential"):
        return "authentication-failed"
    return _ssh_failure(error)


def _visibility(sections, gaps):
    result = {name: SectionVisibility(VISIBLE, "content") for name in sections}
    for name, reason in gaps.items():
        state = (UNPROVEN if reason == "visibility-unproven" else
                 HIDDEN if reason == "permission-denied" else INCOMPLETE)
        result[name] = SectionVisibility(state, reason)
    return result


def collect_zoneflex(device, target, credential, timeout, budget, clock, authorize, inventory_platform, platform):
    if credential.kind != "password" or target.legacy_ssh is not None:
        raise CollectError("ZoneFlex requires a pinned SSH device and an enrolled password")
    if authorize is not None:
        authorize()

    source = _ssh_source("enrolled-account", target.address, target.port)
    deadline = time.monotonic() + timeout
    secret = credential.use()
    events, sections, gaps = [], {}, {}
    interrupted = ""
    phase = "login"
    started = _moment(clock)

    def event(command, began, facts, reason):
        data = json.dumps(facts, sort_keys=True, separators=(",", ":")).encode() if facts else b""
        trace = _finished(device, f"{source} {command}", began, clock,
                          hashlib.sha256(data).hexdigest() if data else EMPTY_SHA256, len(data),
                          OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH)
        events.append(trace)
        return trace

    def request(command, interpret):
        nonlocal budget, interrupted
        if interrupted:
            return None, interrupted
        began = _moment(clock)
        remaining = deadline - time.monotonic()
        reason, facts = "", None
        if remaining <= 0 or budget <= 0:
            reason = interrupted = "timeout" if remaining <= 0 else "output-limit"
        else:
            try:
                reply = shell.run(command, timeout_seconds=remaining, capture_max_bytes=budget)
            except (SessionError, ssh.SshError) as error:
                reason = _reason(error)
                if reason not in l1_ruckus.INCOMPLETE_REASONS:
                    reason = "transport-error"
                interrupted = reason
            else:
                budget -= len(reply.stdout)
                if reply.refusal == "device_cli_error":
                    reason = "command-rejected"
                elif reply.refusal == "unexpected_echo":
                    reason = "unrecognized-output"
                else:
                    body, reason = zoneflex.text(reply.stdout, secret)
                    if reason == "pager" or not reply.complete:
                        reason = interrupted = reason or "truncated"
                    elif not reason and not reply.rc:
                        facts = interpret(body)
                    reason = reason or ("unrecognized-output" if facts is None else "")
        event(command, began, facts, reason)
        return facts, reason

    def section(name, command, interpret):
        facts, reason = request(command, interpret)
        if facts is None:
            gaps[name] = reason
        else:
            sections[name] = facts

    def read_management():
        management = {}
        for service in zoneflex.MANAGEMENT:
            facts, reason = request(f"get {service}", lambda body: zoneflex.management(service, body))
            if facts is not None:
                management.update(facts)
            else:
                gaps[f"management.{service}"] = reason
        if management:
            sections["management"] = management
        else:
            gaps["management"] = gaps["management.https"]

    def read_snmp():
        legacy, legacy_reason = request(zoneflex.SNMP, zoneflex.snmp)
        v3, v3_reason = request(zoneflex.SNMPV3, lambda body: zoneflex.snmp(body, v3=True))
        facts = {}
        for result, reason, keys in ((legacy, legacy_reason, SNMP_LEGACY), (v3, v3_reason, SNMP_V3)):
            for key in keys:
                if result is not None and key in result:
                    facts[key] = result[key]
                elif key != "v3_auth_priv" or result is None or result.get("v3_enabled"):
                    gaps[f"snmp.{key}"] = reason or "visibility-unproven"
        if legacy is not None and v3 is not None and any(legacy[key] != v3[key] for key in
                                                       ("legacy_enabled", "v3_enabled")):
            for key in ("legacy_enabled", "v3_enabled", "v3_auth_priv"):
                facts.pop(key, None)
                gaps[f"snmp.{key}"] = "unrecognized-output"
        if facts:
            sections["snmp"] = facts
        else:
            gaps["snmp"] = legacy_reason or v3_reason or "visibility-unproven"

    def read_wlans():
        listed, reason = request(zoneflex.WLANS, zoneflex.wlans)
        if listed is None:
            gaps["wlan"] = reason
            return
        rows = {}
        for wlan, active in listed.items():
            row = {}
            rows[wlan[4:]] = row
            for family, fields in zoneflex.WLAN_FIELDS.items():
                def interpret(body):
                    facts = zoneflex.wlan_fields(family, wlan, body)
                    return None if family == "state" and facts is not None and facts["active"] != active else facts

                facts, reason = request(f"get {family} {wlan}", interpret)
                if facts is not None:
                    row.update(facts)
                else:
                    for field in fields:
                        gaps.setdefault(f"wlan.{field}", reason)
        sections["wlan"] = rows

    try:
        with ruckus_zoneflex_ssh.open_session(
            target, credential, login=credential.login, audit_reads=True,
            connect_timeout_seconds=min(timeout, 20.0), timeout_seconds=timeout,
            idle_timeout_seconds=min(timeout, 15.0), capture_max_bytes=budget,
        ) as shell:
            phase = zoneflex.VERSION
            section("identity", phase, lambda body: zoneflex.identity(body, secret))
            phase = zoneflex.MODE
            if "identity" in sections:
                mode, reason = request(phase, lambda body: {} if zoneflex.standalone(body) else None)
            else:
                mode, reason = None, gaps["identity"]
            if mode is None:
                failure = events[-1]
                raise CollectError(f"{source}: ZoneFlex standalone identity unverified ({reason})", failure, events)

            read_management()
            _, gaps["acl"] = request("get remote-mgmt", lambda body: zoneflex.auxiliary("get remote-mgmt", body))
            read_snmp()
            request("get snmp-acl", lambda body: zoneflex.auxiliary("get snmp-acl", body))
            section("syslog", zoneflex.SYSLOG, zoneflex.syslog)
            section("ntp", zoneflex.NTP, zoneflex.ntp)
            _, gaps["admin"] = request("get login", lambda body: zoneflex.auxiliary("get login", body))
            read_wlans()
            phase = "logout"
    except (SessionError, ssh.SshError, hostkey.HostKeyError) as error:
        reason = _reason(error)
        failure = event(phase, started, None, reason)
        if phase != "logout":
            raise CollectError(f"{source} {phase}: {reason}", failure, events) from None
        interrupted = interrupted or reason

    for name in ("acl", "admin"):
        gaps[name] = gaps[name] or "visibility-unproven"
    tree = l1_ruckus.Snapshot(sections, gaps)
    text = tree.text()
    data = text.encode("utf-8")
    identity = sections["identity"]
    support = tested.support(inventory_platform, identity["version"], TESTED_BUILDS, model=identity["model"])
    metadata = SnapshotMetadata(
        inventory_platform, _visibility(sections, gaps), auxiliary={"firmware_support": support},
        complete=not interrupted, tree=tree,
    )
    return Snapshot(device, platform, CHANNEL_SSH, source, hashlib.sha256(data).hexdigest(),
                    len(data), _moment(clock), ADAPTER, text, metadata), tuple(events)
