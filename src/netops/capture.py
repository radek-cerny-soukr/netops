"""Operator CLI that stores state snapshots or configuration backups through the public Helper endpoint.

A host timer runs it (state every 15 minutes, config daily; recipe in components/netops-helper/docs/history.md);
the Helper has no scheduler of its own. Two runs of the same kind never overlap: a run holds an exclusive lock
(`--lock-file`, default in $XDG_RUNTIME_DIR or the temporary directory) and a second run exits as failed with
`capture_running` without calling the Helper.

`--kind state` calls history_capture over every page of the authorized selection. A unit counts as captured only
with a stored, untruncated ok/empty snapshot (`trend: true`). A required missing unit (an explicitly named kind
or switch, or a step over the per-target cap) and a page whose group selection could not be verified make the
run incomplete. Units that stopped on the per-target read budget (read_limit), the rate limit or the deadline are
continued by their exact (target, kind, managed switch) in rounds until they are captured: a unit pending again goes
to the next round, at most MAX_RETRIES continuation calls and MAX_RETRY_WAIT_SECONDS of waiting per run (then
`retry_limit`); units already captured keep their result. A rate-limited unit is retried when the Helper asks to
wait at most 120 seconds. A target that the Helper reports as failed or partial while every unit it lists was stored
is listed in `targets` and makes the run incomplete.

Every reply is checked against its request before anything in it is counted: the targets (explicit selection, past
the cursor, in order, no repeat), the kinds and managed switches (no unit twice in one reply, every kind named in
`--kinds` accounted for on every target that did not fail), the confirmed write of every stored unit (its snapshot
ID), the cursor and the waits. A reply that does not match ends the run with `invalid_response`. A call
that fails ends the run as well and keeps what earlier replies confirmed, with the last confirmed page in
`position`: `page_refused` with a fixed refusal reason when the call provably did not run, and
`effect_unknown` when the call may have stored snapshots (connection lost after sending, a gateway error without
`operation_may_have_completed: false`, a reply that cannot be read). A call is repeated only after the gateway
reported that it did not run and allowed an automatic retry (`server_busy`), once and only when the gateway asks to
wait at most 120 seconds; a call with an unknown effect is never repeated.
`--kind config` calls config_backup for selected targets with an SSH platform and both read and compare rights.
Automatic selection lists policy exclusions in `skipped`. An explicit policy exclusion makes the run incomplete.
If cleanup or storage measurement fails, `issues` includes `retention_failed`. Confirmed snapshots remain stored.

Exit status: 0 complete (every unit stored with a complete snapshot, the whole selection covered); 2 incomplete
(at least one unit stored data: an ok, empty, partial or incomplete snapshot with a confirmed ID; the rest is listed
with its reason); 1 failed (no unit stored data, the run could not start, or the selection was empty with an issue).
An empty state selection without an issue is incomplete. Automatic config selection needs an authorized target.
"""
from __future__ import annotations

import fcntl
import itertools
import json
import os
import re
import tempfile
import time

import httpx

from netops_core.history_kinds import DEFAULT_ALIAS, DEFAULT_KINDS
from netops_core.inputs import InputError

from .operator_client import client as _client
from .strict_json import strict_pairs

PROTOCOL = "2025-06-18"
EXIT_STATUS = {"complete": 0, "incomplete": 2, "failed": 1}
MAX_RETRY_SECONDS = 120
STATE_TIMEOUT_SECONDS = 45
STATE_HTTP_MARGIN_SECONDS = 25
CONFIG_HTTP_SECONDS = 700
CONFIG_RETRY_SECONDS = 30
CONFIG_RIGHTS = frozenset({"read", "compare"})
# Seconds to wait before the single repeat of a call the gateway refused before running it (server_busy).
BUSY_RETRY_SECONDS = 1
COMPLETE_UNITS = frozenset({"ok", "empty"})
UNIT_STATUSES = frozenset({"ok", "empty", "partial", "failed"})
# Unit statuses with stored rows: the unit counts as stored work when its snapshot ID confirms the write.
DATA_UNITS = frozenset({"ok", "empty", "partial", "incomplete"})
TARGET_STATUSES = frozenset({"complete", "partial", "failed"})
SNAPSHOT_ID = {"state": re.compile(r"hs_[0-9a-f]{32}"), "config": re.compile(r"cfg_[0-9a-f]{32}")}
# Issues of a call that ends the run (no further page or continuation).
STOPPED = frozenset({"page_refused", "effect_unknown", "invalid_response"})
RETRY_REASONS = frozenset({"read_limit", "rate_limited", "timeout"})
MAX_RETRIES = 64
# Seconds a run may wait in total for rate-limited continuations (it stays inside a 15-minute timer interval).
MAX_RETRY_WAIT_SECONDS = 600

# The marker is issued at admission, never inferred from the text of a tool error.
CAPTURE_TOOLS = frozenset({"helper_status", "target_scope", "config_backup", "history_capture"})
REFUSAL_KEY = "netops/capture_refusal"
ADMISSION_REASONS = frozenset({
    "invalid_params", "invalid_request", "pending_limit", "role_busy", "rate_limited", "unknown_alias",
    "policy_rejected", "role_rejected", "vault_permission", "vault_schema", "auth_material", "policy_schema",
    "policy_scope", "internal_error", "message_size_limit", "redaction_profile_removed",
})
BACKUP_REFUSALS = frozenset({"capture_busy", "fortiadc_backup_key_missing", "history_not_retained",
                             "history_unavailable", "audit_preflight_failed"})
HTTP_REFUSALS = {400: ("invalid_json", "query_parameters_are_not_supported"),
                 401: ("authentication_required",), 413: ("message_size_limit",)}
PROJECTION_FIELDS = frozenset({"strict_layer", "strict_coverage", "disclosure_summary", "security_modes"})
FAILED_BACKUP_FIELDS = PROJECTION_FIELDS | {
    "target", "platform", "origin", "ok", "status", "history_retained", "reason", "error_code",
    "retry_after_seconds", "device_output_trust",
}


def refusal_meta(tool, reason):
    return {REFUSAL_KEY: {"tool": tool, "reason": reason}}


def _refusal(reason):
    return {"refusal": {"status": "refused", "reason": reason}}


class GatewayError(ValueError):
    pass


class CallFailed(GatewayError):
    """Only a confirmed refusal can have an automatic retry delay."""

    def __init__(self, refusal=None, retry_after=None):
        super().__init__("page_refused" if refusal else "effect_unknown")
        self.details = _refusal(refusal) if refusal else {}
        self.retry_after = retry_after  # seconds, only when the gateway allows an automatic retry

    @property
    def reason(self):
        return str(self)


class InvalidResponse(GatewayError):
    """A reply that does not match its request; nothing in it is counted."""

    reason = "invalid_response"
    details = {}


def _http_failure(error):
    """Classify a failed HTTP exchange by what the gateway reported about the operation."""
    if isinstance(error, (httpx.ConnectError, httpx.UnsupportedProtocol)):
        return CallFailed("not_delivered")
    if not isinstance(error, httpx.HTTPStatusError):
        return CallFailed()
    response = error.response
    try:
        body = response.json(object_pairs_hook=strict_pairs)
    except (ValueError, RecursionError):
        return CallFailed()
    if not isinstance(body, dict):
        return CallFailed()
    code = body.get("error")
    if set(body) == {"error"} and code in HTTP_REFUSALS.get(response.status_code, ()):
        return CallFailed(code)
    if (response.status_code != 503 or set(body) != {"error", "automatic_retry", "operation_may_have_completed"}
            or body["operation_may_have_completed"] is not False):
        return CallFailed()
    if code == "audit_unavailable" and body["automatic_retry"] is False:
        return CallFailed(code)
    if code == "server_busy" and body["automatic_retry"] is True:
        header = response.headers.get("Retry-After", str(BUSY_RETRY_SECONDS))
        wait = int(header) if re.fullmatch(r"[0-9]{1,3}", header) else None
        return CallFailed(code, wait if wait is not None and wait <= MAX_RETRY_SECONDS else None)
    return CallFailed()


class HelperClient:
    """Minimal MCP client of the public HTTPS endpoint (JSON responses, no progress stream)."""

    def __init__(self, client, endpoint, sleep=time.sleep):
        self.client = client
        self.endpoint = endpoint
        self.sleep = sleep
        self.ids = itertools.count(1)
        self.session_headers = {"MCP-Protocol-Version": PROTOCOL}

    def _request(self, method, params=None, *, notification=False, timeout=None):
        request = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            request["params"] = params
        if not notification:
            request["id"] = next(self.ids)
        try:
            response = self.client.post(self.endpoint, json=request, headers=self.session_headers,
                                        **({"timeout": timeout} if timeout is not None else {}))
            response.raise_for_status()
        except httpx.HTTPError as error:
            raise _http_failure(error) from None
        if notification:
            return None, response
        try:
            payload = response.json(object_pairs_hook=strict_pairs)
        except (ValueError, RecursionError):
            raise CallFailed() from None
        if (not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0"
                or type(payload.get("id")) is not int or payload["id"] != request["id"]):
            raise CallFailed()
        if set(payload) == {"jsonrpc", "id", "error"}:
            error = payload["error"]
            if (isinstance(error, dict) and set(error) <= {"code", "message", "data"}
                    and type(error.get("code")) is int and error["code"] == -32602 and _text(error.get("message"))):
                data = error.get("data")
                if "data" not in error or (isinstance(data, dict) and data.get("category") == "invalid_params"
                                           and set(data) <= PROJECTION_FIELDS | {"category", "field"}):
                    raise CallFailed("invalid_params")
            raise CallFailed()
        if set(payload) != {"jsonrpc", "id", "result"} or not isinstance(payload["result"], dict):
            raise CallFailed()
        return payload["result"], response

    def initialize(self):
        initialized, response = self._request("initialize", {
            "protocolVersion": PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "netops capture", "version": "1"},
        })
        if initialized.get("protocolVersion") != PROTOCOL:
            raise GatewayError("unsupported MCP protocol")
        if "Mcp-Session-Id" in response.headers:
            self.session_headers["Mcp-Session-Id"] = response.headers["Mcp-Session-Id"]
        self._request("notifications/initialized", notification=True)

    def call(self, name, arguments, timeout):
        """One tool call, repeated once only when the gateway reported that it did not run and allows a retry."""
        for attempt in (1, 2):
            try:
                result, _ = self._request("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)
            except CallFailed as error:
                if attempt == 1 and error.retry_after is not None:
                    self.sleep(error.retry_after)
                    continue
                raise
            break
        structured = result.get("structuredContent")
        meta = result.get("_meta", {})
        if result.get("isError") is True:
            return _tool_failure(name, arguments, result)
        if (result.get("isError", False) is not False or not isinstance(structured, dict)
                or not isinstance(meta, dict) or REFUSAL_KEY in meta):
            raise CallFailed()
        return structured


def _text(value):
    return isinstance(value, str) and bool(value)


def _name_set(values):
    if not isinstance(values, list) or not all(_text(name) and name.strip() for name in values):
        raise InvalidResponse
    return set(values)


def _wait(value):
    """A wait in whole seconds named by the Helper; anything else (negative, text, bool) is invalid."""
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise InvalidResponse
    return value


def _known(value, statuses):
    """True for a text status of `statuses`; a list, an object or a number is never a status."""
    return isinstance(value, str) and value in statuses


def _checked_names(item):
    """The optional managed switch and reason of a unit, a missing unit or a pending unit: text when present."""
    for name in ("managed_switch", "reason"):
        if item.get(name) is not None and not _text(item[name]):
            raise InvalidResponse


def _unit_key(target, unit):
    return target, unit.get("kind"), unit.get("managed_switch")


def _count(value):
    if type(value) is not int or value < 0:
        raise InvalidResponse
    return value


def _checked_unit(unit, kinds, seen_ids):
    """One unit of a reply: the requested kind, a known status and, for stored data, a confirmed write."""
    if not isinstance(unit, dict) or not _text(unit.get("kind")) or not _known(unit.get("status"), UNIT_STATUSES):
        raise InvalidResponse
    if kinds is not None and unit["kind"] not in kinds:
        raise InvalidResponse
    _checked_names(unit)
    rows = _count(unit.get("row_count"))
    if type(unit.get("truncated")) is not bool or (unit["status"] == "empty" and rows):
        raise InvalidResponse
    identity = unit.get("snapshot_id")
    if identity is not None:
        if not isinstance(identity, str) or SNAPSHOT_ID["state"].fullmatch(identity) is None or identity in seen_ids:
            raise InvalidResponse
        seen_ids.add(identity)
    entry = {name: unit[name] for name in ("kind", "managed_switch", "status", "snapshot_id", "reason") if name in unit}
    if unit["status"] in DATA_UNITS and identity is None:
        # The Helper names the stored snapshot of every unit it stored; without it the write is not confirmed.
        entry.update(status="failed", reason="unconfirmed_write")
    elif unit["status"] in DATA_UNITS and unit["truncated"]:
        if entry.get("reason"):
            entry["helper_reason"] = entry["reason"]
        entry.update(status="partial", reason="truncated")
    entry["trend"] = entry["status"] in COMPLETE_UNITS
    return entry


def _check_selection(selection, names, after, continuation):
    """Check this inventory read. Only a request without a cursor accounts for all matches."""
    total = _count(selection.get("matched"))
    returned = _count(selection.get("returned"))
    remaining = _count(selection.get("remaining"))
    unverified = _count(selection.get("unverified"))
    if returned != len(names) or total < returned + remaining:
        raise InvalidResponse
    if after is None and total != returned + remaining:
        raise InvalidResponse
    # A target that left the requested group can give a complete, empty continuation.
    if continuation and (returned > 1 or remaining or (not returned and unverified)):
        raise InvalidResponse
    if "next_after" not in selection:
        raise InvalidResponse
    if remaining:
        if not names or selection["next_after"] != names[-1]:
            raise InvalidResponse
    elif selection["next_after"] is not None:
        raise InvalidResponse


def _checked_pending(waiting, kinds, key):
    """Validate pending work before checking each device against its pending units."""
    pending_keys = set()
    for item in waiting:
        if not isinstance(item, dict) or not _text(item.get("target")) or not _text(item.get("kind")) \
                or (kinds is not None and item["kind"] not in kinds):
            raise InvalidResponse
        _checked_names(item)
        _wait(item.get("retry_after_seconds"))
        pending_key = _unit_key(item["target"], item)
        if (key is not None and pending_key != key) or pending_key in pending_keys:
            raise InvalidResponse
        pending_keys.add(pending_key)
    return pending_keys


def _retention_failed(reply):
    retention = reply.get("retention")
    return isinstance(retention, dict) and retention.get("ok") is False


def _state_page(page, arguments, seen_ids, key=None):
    """Check one reply and return (units, targets, pending, issues, unknown groups, selection).

    `key` is the (target, kind, managed switch) of a continuation; a page of the selection has none. Raises
    CallFailed when the Helper reports the call as failed (ok=false), InvalidResponse when the reply does not match.
    """
    if not isinstance(page, dict):
        raise InvalidResponse
    if page.get("ok", True) is False or page.get("status") == "failed":
        # A failed page can still contain evidence of writes.
        raise CallFailed()
    if page.get("ok", True) is not True or page.get("status") not in ("complete", "partial"):
        raise InvalidResponse
    selection = page.get("selection")
    devices = page.get("devices")
    waiting = page.get("pending")
    if not isinstance(selection, dict) or not isinstance(devices, list) or not isinstance(waiting, list):
        raise InvalidResponse
    after = arguments.get("after")
    requested = set(arguments["targets"]) if "targets" in arguments else None
    kinds = named = None
    if "kinds" in arguments:
        named = set(arguments["kinds"]) - {DEFAULT_ALIAS}
        kinds = named | set(DEFAULT_KINDS) if DEFAULT_ALIAS in arguments["kinds"] else named
    issues = set()
    if _retention_failed(page):
        issues.add("retention_failed")
    if selection.get("unverified"):
        issues.add("group_unverified")
    unknown = _name_set(selection.get("unknown_inventory_groups", []))
    if not unknown.issubset(arguments.get("inventory_groups", ())):
        raise InvalidResponse
    if unknown:
        issues.add("unknown_inventory_groups")
    pending_keys = _checked_pending(waiting, kinds, key)
    units, targets, names, page_ids = {}, {}, [], set()
    for device in devices:
        if not isinstance(device, dict) or not _text(device.get("target")):
            raise InvalidResponse
        target = device["target"]
        if (requested is not None and target not in requested) or (after is not None and target <= after) \
                or (names and target <= names[-1]) or not _known(device.get("status"), TARGET_STATUSES):
            raise InvalidResponse  # an unrelated, repeated or out-of-order target
        if device.get("reason") is not None and not _text(device["reason"]):
            raise InvalidResponse
        names.append(target)
        device_units, required = device.get("units"), device.get("missing")
        if not isinstance(device_units, list) or not isinstance(required, list):
            raise InvalidResponse
        status = device["status"]
        accounted = {kind for name, kind, _ in pending_keys if name == target}
        has_pending = bool(accounted)
        if status == "complete" and (has_pending or not device_units or device.get("reason")):
            raise InvalidResponse
        listed = []
        for unit in device_units:
            entry = _checked_unit(unit, kinds, page_ids)
            unit_key = _unit_key(target, entry)
            if key is not None and unit_key != key:
                raise InvalidResponse  # a continuation answers its own unit only
            if unit_key in units:
                raise InvalidResponse  # one reply reports a unit once; a continuation repeats it in its own reply
            # Compare the Helper's original statuses before a local downgrade for truncation or a missing ID.
            if status == "complete" and unit["status"] not in COMPLETE_UNITS:
                raise InvalidResponse
            if unit_key in pending_keys and unit["status"] != "failed":
                raise InvalidResponse
            accounted.add(entry["kind"])
            units[unit_key] = {"target": target, **entry}
            listed.append(units[unit_key])
        for item in required:
            if (not isinstance(item, dict) or not _text(item.get("kind"))
                    or type(item.get("required", False)) is not bool):
                raise InvalidResponse
            _checked_names(item)
            if not item.get("required"):
                continue
            accounted.add(item["kind"])
            unit_key = _unit_key(target, item)
            if (status == "complete" or unit_key in units or unit_key in pending_keys
                    or (key is not None and unit_key != key)):
                raise InvalidResponse
            # An explicitly selected unit that is not measured: never dropped from the run's result.
            units[unit_key] = {"target": target, "status": "failed", **{
                name: item[name] for name in ("kind", "managed_switch", "reason") if name in item}, "trend": False}
            listed.append(units[unit_key])
        if named is not None and status != "failed" and not named <= accounted:
            # The Helper reports every kind named in the request as a unit, as pending or as a required missing unit;
            # only a failed target may stop before it.
            raise InvalidResponse
        if status == "partial" and has_pending and not device.get("reason"):
            # The pending units describe this failure. A successful continuation can resolve it.
            continue
        if not listed:
            targets[target] = {"target": target, "status": "failed", "reason": device.get("reason") or "no_units"}
        elif status == "failed" or (status == "partial" and (device.get("reason") or all(u["trend"] for u in listed))):
            # A separate target failure persists even if a pending unit later succeeds.
            targets[target] = {"target": target, "status": status, "reason": device.get("reason") or "target_" + status}
    if any(target not in names for target, _, _ in pending_keys):
        raise InvalidResponse
    _check_selection(selection, names, after, key is not None)
    partial = selection["remaining"] or selection["unverified"] or waiting or any(
        device["status"] != "complete" for device in devices)
    if page["status"] != ("partial" if partial else "complete") or not seen_ids.isdisjoint(page_ids):
        raise InvalidResponse
    seen_ids.update(page_ids)
    return units, targets, waiting, issues, unknown, selection


def _merge(units, found):
    """Keep a captured unit; any other result replaces an earlier one of the same unit."""
    for key, unit in found.items():
        if units.get(key, {}).get("status") not in COMPLETE_UNITS:
            units[key] = unit


def capture_state(helper, args, sleep=time.sleep):
    selection = {}
    if args.target:
        selection["targets"] = sorted(set(args.target))
    if args.inventory_group:
        selection["inventory_groups"] = sorted(set(args.inventory_group))
    if args.kinds:
        selection["kinds"] = list(dict.fromkeys(args.kinds))
    timeout = STATE_TIMEOUT_SECONDS + STATE_HTTP_MARGIN_SECONDS
    units, targets, issues, pending, seen_ids = {}, {}, set(), [], set()
    unknown = set()
    position = {"pages": 0, "next_after": None, "complete": False}
    details = {}
    covered = set()
    previous_remaining = None
    after = None
    # Each nonterminal page advances to its last name, even if the inventory grows.
    while True:
        arguments = {**selection, "timeout_seconds": STATE_TIMEOUT_SECONDS, **({"after": after} if after else {})}
        try:
            page = helper.call("history_capture", arguments, timeout)
            found, failed_targets, waiting, page_issues, missing, counts = _state_page(page, arguments, seen_ids)
        except (CallFailed, InvalidResponse) as error:
            # Keep what earlier pages confirmed; the next run starts again (a call with an unknown effect is never
            # repeated: its snapshots, if any, are found by history_changes).
            issues.add(error.reason)
            details = error.details
            break
        # A change on either side of the cursor can leave a gap in an otherwise valid sweep.
        tail = counts["returned"] + counts["remaining"]
        if after is not None and (tail != previous_remaining or counts["matched"] - tail != len(covered)):
            issues.add("selection_changed")
        previous_remaining = counts["remaining"]
        after = counts["next_after"]
        covered.update(device["target"] for device in page["devices"])
        _merge(units, found)
        targets.update(failed_targets)
        issues.update(page_issues)
        unknown.update(missing)
        pending.extend(waiting)
        position["pages"] += 1
        position["next_after"] = after
        if after is None:
            position["complete"] = True
            break
    if position["complete"] and "targets" in selection:
        for target in set(selection["targets"]) - covered:
            targets[target] = {"target": target, "status": "failed", "reason": "target_missing"}
    # Keep no_units for an unresolved target that initially reported only pending work.
    pending_only = {item["target"] for item in pending}
    if pending_only:
        pending_only.difference_update(target for target, _, _ in units)
    retry = {}
    for item in pending:
        key = _unit_key(item["target"], item)
        units.setdefault(key, _pending_unit(item, key))
        if issues & STOPPED:
            # Keep pending work in the summary, but never continue after a stopped page.
            units[key]["reason"] = item.get("reason") or "pending"
        else:
            units[key]["reason"] = item.get("reason") or units[key].get("reason") or "pending"
            _retry_after(retry, key, item)

    # Continue every pending unit by its exact (target, kind, serial) until it is captured, stops for another
    # reason or the run has made MAX_RETRIES continuation calls; a unit pending again (read_limit, timeout, or
    # rate_limited with a wait of at most MAX_RETRY_SECONDS) goes to the next round. A failed continuation ends the
    # run like a failed page.
    calls = waited = 0
    while retry:
        wait = max(retry.values(), default=0)
        if waited + wait > MAX_RETRY_WAIT_SECONDS:
            for key in retry:
                units[key]["reason"] = "retry_limit"
            break
        if wait:
            sleep(wait)
            waited += wait
        current, retry = retry, {}
        for key in current:
            if calls >= MAX_RETRIES or issues & STOPPED:
                units[key]["reason"] = "retry_limit" if calls >= MAX_RETRIES else units[key]["reason"]
                continue
            calls += 1
            target, kind, serial = key
            arguments = {**selection, "targets": [target], "kinds": [kind], "timeout_seconds": STATE_TIMEOUT_SECONDS,
                         "managed_switches": [serial] if serial else []}
            try:
                page = helper.call("history_capture", arguments, timeout)
                found, failed_targets, waiting, page_issues, missing, _ = _state_page(page, arguments, seen_ids, key)
            except (CallFailed, InvalidResponse) as error:
                issues.add(error.reason)
                details = error.details
                units[key]["reason"] = error.reason
                continue
            _merge(units, found)
            targets.update(failed_targets)
            issues.update(page_issues)
            unknown.update(missing)
            if units[key].get("status") in COMPLETE_UNITS:
                continue
            for item in waiting:
                units[key]["reason"] = item.get("reason") or units[key]["reason"]
                _retry_after(retry, key, item)
    for item in pending:
        target = item["target"]
        if target in pending_only and not units[_unit_key(target, item)]["trend"]:
            targets.setdefault(target, {"target": target, "status": "failed", "reason": "no_units"})
    return {"units": list(units.values()), "targets": list(targets.values()), "issues": sorted(issues),
            "position": position, **details, **({"unknown_inventory_groups": sorted(unknown)} if unknown else {})}


def _pending_unit(item, key):
    return {"target": item["target"], "kind": item["kind"], **({"managed_switch": key[2]} if key[2] else {}),
            "status": "failed", "reason": item.get("reason") or "pending", "trend": False}


def _retry_after(retry, key, item):
    """Schedule a continuation of a pending unit: at once, or after the rate-limit wait the Helper named."""
    wait = item.get("retry_after_seconds")
    if item.get("reason") in ("read_limit", "timeout"):
        retry.setdefault(key, 0)
    elif item.get("reason") == "rate_limited" and type(wait) is int and 0 < wait <= MAX_RETRY_SECONDS:
        retry[key] = max(wait, retry.get(key, 0))


def _config_targets(helper, args):
    if args.target:
        return sorted(set(args.target)), None
    status = helper.call("helper_status", {}, 30)
    aliases = _name_set(status.get("target_aliases"))
    if "aliases" in status and _name_set(status["aliases"]) != aliases:
        raise InvalidResponse
    invalid = status.get("invalid_target_count", 0)
    if status.get("ok", True) is not True or type(invalid) is not int or invalid < 0:
        raise InvalidResponse
    return sorted(aliases), invalid


def _config_scope(scope, target):
    """(inventory groups, config access, platform) of a target_scope reply for this target."""
    # null means empty as in 1.0.24 (the Helper omits these members instead); any other type is invalid.
    groups = scope.get("inventory_groups")
    groups = [] if groups is None else groups
    inventory = scope.get("read_inventory")
    inventory = {} if inventory is None else inventory
    access = inventory.get("config_access") if isinstance(inventory, dict) else False
    access = [] if access is None else access
    if scope.get("ok", True) is not True or scope.get("target", target) != target or "ssh_platform" not in scope:
        raise InvalidResponse
    platform = scope["ssh_platform"]
    rights = _name_set(access)
    if not rights <= CONFIG_RIGHTS or (platform is not None and not _text(platform)):
        raise InvalidResponse
    return _name_set(groups), rights, platform


def _config_platform(platform):
    """Only the Fortinet alias differs from the platform of the stored backup."""
    from netops_core.platforms import MANIFEST

    spec = MANIFEST.get("fortios")
    if platform == spec.helper and platform in spec.aliases:
        return spec.os
    return platform


def _failed_receipt(result):
    return (result.get("status") == "failed" and result.get("ok") is False
            and result.get("history_retained", False) is False
            and not any(key in result for key in ("snapshot_id", "captured_at", "bytes", "retention", "identical_to"))
            and ("error_code" not in result or "reason" not in result or result["error_code"] == result["reason"]))


def _config_outcome(result, target, platform, seen_ids):
    """Check a backup receipt before counting the write or allowing a retry."""
    if result.get("target") != target or _config_platform(result.get("platform")) != _config_platform(platform):
        raise InvalidResponse

    # Reserve even a disputed ID for this run. A failed unit keeps it for lookup but never counts as stored.
    identity = result.get("snapshot_id")
    valid_id = isinstance(identity, str) and SNAPSHOT_ID["config"].fullmatch(identity) is not None
    fresh = valid_id and identity not in seen_ids
    invalid = {"status": "failed", "reason": "invalid_response"}
    if valid_id:
        seen_ids.add(identity)
        invalid["snapshot_id"] = identity

    status = result.get("status")
    reason = result.get("reason")
    if status in ("ok", "complete", "incomplete"):
        if (result.get("ok") is not True or result.get("history_retained", True) is not True
                or "error_code" in result or reason == "capture_busy"):
            return invalid
        if not fresh:
            return {**invalid, "reason": "unconfirmed_write"}
        return {"status": "incomplete" if status == "incomplete" else "ok", "snapshot_id": identity,
                **({"reason": reason} if _text(reason) else {})}

    if not _failed_receipt(result):
        return invalid
    code = result.get("error_code", reason)
    if code == "capture_busy" and set(result) <= FAILED_BACKUP_FIELDS:
        return {"status": "failed", "reason": code, **_refusal(code)}
    return {"status": "failed", "reason": "effect_unknown"}


def _tool_failure(name, arguments, result):
    """Only a marked, matching busy receipt can enter the existing backup retry loop."""
    meta = result.get("_meta")
    marker = meta.get(REFUSAL_KEY) if isinstance(meta, dict) else None
    structured = result.get("structuredContent")
    if (not isinstance(marker, dict) or set(marker) != {"tool", "reason"} or marker["tool"] != name
            or set(meta) - {REFUSAL_KEY, "netops/redactions", "netops/device-output-trust"}
            or not isinstance(result.get("content"), list) or not result["content"]
            or not all(isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str)
                       for item in result["content"])
            or set(result) - {"content", "isError", "_meta", "structuredContent"}):
        raise CallFailed()
    reason = marker["reason"]
    if "structuredContent" not in result and set(meta) == {REFUSAL_KEY} and _known(reason, ADMISSION_REASONS):
        raise CallFailed(reason)
    if (reason in ("delegated-results-denied", "read-scope-denied") and isinstance(structured, dict)
            and structured.get("ok") is False and structured.get("reason") == reason
            and set(structured) <= PROJECTION_FIELDS | {"ok", "reason"}):
        raise CallFailed(reason)
    if name != "config_backup" or not _known(reason, BACKUP_REFUSALS) or not isinstance(structured, dict):
        raise CallFailed()
    if (set(structured) - FAILED_BACKUP_FIELDS or structured.get("target") != arguments["target"]
            or _config_platform(structured.get("platform")) != _config_platform(arguments["platform"])
            or structured.get("origin", "backup") != "backup" or structured.get("error_code") != reason
            or not _failed_receipt(structured)):
        raise CallFailed()
    if reason == "capture_busy":
        wait = structured.get("retry_after_seconds", CONFIG_RETRY_SECONDS)
        if type(wait) is int and 0 <= wait <= MAX_RETRY_SECONDS:
            return structured
        raise CallFailed()
    if "retry_after_seconds" in structured:
        raise CallFailed()
    raise CallFailed(reason)


def capture_config(helper, args, sleep=time.sleep):
    units, seen_ids = [], set()
    groups = set(args.inventory_group or ())
    unmatched = groups.copy()
    targets, invalid = _config_targets(helper, args)
    skipped, issues = [], set()
    if invalid:
        issues.add("invalid_targets")
    for target in targets:
        unit = {"target": target, "kind": "config"}
        try:
            scope_groups, access, platform = _config_scope(helper.call("target_scope", {"target": target}, 30), target)
        except InvalidResponse:
            units.append({**unit, "status": "failed", "reason": "invalid_response"})
            continue
        except (httpx.HTTPError, GatewayError) as error:
            details = error.details if isinstance(error, CallFailed) else {}
            units.append({**unit, "status": "failed", "reason": "target_scope_unavailable", **details})
            continue
        unmatched.difference_update(scope_groups)
        if groups and groups.isdisjoint(scope_groups):
            continue
        if platform is None or access != CONFIG_RIGHTS:
            if args.target:
                units.append({**unit, "status": "failed", "reason": "policy_scope"})
                issues.add("policy_scope")
            else:
                skipped.append({"target": target, "reason": "policy_scope"})
            continue
        for attempt in (1, 2):
            try:
                result = helper.call("config_backup", {"target": target, "platform": platform}, CONFIG_HTTP_SECONDS)
                outcome = _config_outcome(result, target, platform, seen_ids)
                if outcome["status"] in DATA_UNITS and _retention_failed(result):
                    issues.add("retention_failed")
                if outcome.get("reason") == "capture_busy":
                    wait = _wait(result.get("retry_after_seconds", CONFIG_RETRY_SECONDS))
                    if wait is None or wait > MAX_RETRY_SECONDS:
                        raise InvalidResponse
                    if attempt == 1:
                        sleep(wait)
                        continue
            except (CallFailed, InvalidResponse) as error:
                outcome = {"status": "failed", "reason": error.reason, **error.details}
            break
        units.append({**unit, **outcome})
    if unmatched:
        issues.add("unmatched_inventory_groups")
    if not args.target and not units and (skipped or not issues):
        issues.add("no_authorized_targets")
    return {"units": units, "skipped": skipped, "issues": sorted(issues),
            **({"invalid_target_count": invalid} if invalid is not None else {}),
            **({"unmatched_inventory_groups": sorted(unmatched)} if unmatched else {})}


def summary(units, targets=(), issues=()):
    """A run without stored data fails except for empty state selections and explicit policy exclusions."""
    stored = [unit for unit in units if unit.get("status") in DATA_UNITS and unit.get("snapshot_id")]
    if units and len(stored) == len(units) and not targets and not issues \
            and all(unit["status"] in COMPLETE_UNITS for unit in units):
        return "complete"
    if stored or not (units or targets or issues):
        return "incomplete"
    if (units and set(issues) - {"unmatched_inventory_groups"} == {"policy_scope"}
            and all(unit.get("reason") == "policy_scope" for unit in units)):
        return "incomplete"
    return "failed"


def _lock_path(args):
    explicit = getattr(args, "lock_file", None)
    if explicit:
        return explicit
    directory = os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir()
    return os.path.join(directory, f"netops-capture-{args.kind}-{os.getuid()}.lock")


def _exclusive(args):
    """An exclusive non-blocking lock of this capture kind, or None when another run holds it."""
    descriptor = os.open(_lock_path(args), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(descriptor)
        return None
    return descriptor


def main(args, client_factory=_client, sleep=time.sleep):
    result = {"kind": args.kind, "status": "failed", "units": []}
    try:
        lock = _exclusive(args)
    except OSError:
        result["reason"] = "lock_unavailable"
        print(json.dumps(result, allow_nan=False))
        return EXIT_STATUS["failed"]
    if lock is None:
        result["reason"] = "capture_running"
        print(json.dumps(result, allow_nan=False))
        return EXIT_STATUS["failed"]
    try:
        return _run(args, result, client_factory, sleep)
    finally:
        os.close(lock)


def _run(args, result, client_factory, sleep):
    try:
        timeout = CONFIG_HTTP_SECONDS if args.kind == "config" else STATE_TIMEOUT_SECONDS + STATE_HTTP_MARGIN_SECONDS
        with client_factory(args, timeout) as client:
            helper = HelperClient(client, args.endpoint, sleep)
            helper.initialize()
            outcome = (capture_config if args.kind == "config" else capture_state)(helper, args, sleep)
        result.update(outcome, status=summary(outcome["units"], outcome.get("targets", []), outcome["issues"]))
    except InvalidResponse:
        result["reason"] = "invalid_response"
    except CallFailed as error:
        result.update(reason="gateway_unavailable", **error.details)
    except (httpx.HTTPError, InputError, OSError, ValueError):
        result["reason"] = "gateway_unavailable"
    print(json.dumps(result, allow_nan=False))
    return EXIT_STATUS[result["status"]]
