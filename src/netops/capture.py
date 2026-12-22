"""Operator CLI that stores state snapshots or configuration backups through the public Helper endpoint.

A host timer runs it (state every 15 minutes, config daily; recipe in components/netops-helper/docs/history.md);
the Helper has no scheduler of its own. Two runs of the same kind never overlap: a run holds an exclusive lock
(`--lock-file`, default in $XDG_RUNTIME_DIR or the temporary directory) and a second run exits as failed with
`capture_running` without calling the Helper.

`--kind state` calls history_capture over every page of the authorized selection. A unit counts as captured only
with a stored ok/empty snapshot (`trend: true`); a unit the Helper reports in `missing` as required (an explicitly
named kind or switch, or a step over the per-target cap) and a page whose group selection could not be verified make
the run incomplete. Units that stopped on the per-target read budget (read_limit), the rate limit or the deadline are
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
`position`: `page_refused` when the gateway or the Helper reported that the call did not run or failed, and
`effect_unknown` when the call may have stored snapshots (connection lost after sending, a gateway error without
`operation_may_have_completed: false`, a reply that cannot be read). A call is repeated only after the gateway
reported that it did not run and allowed an automatic retry (`server_busy`), once and only when the gateway asks to
wait at most 120 seconds; a call with an unknown effect is never repeated.
`--kind config` calls config_backup for every selected target whose policy allows configuration read and compare.

Exit status: 0 complete (every unit stored with a complete snapshot, the whole selection covered); 2 incomplete
(at least one unit stored data: an ok, empty, partial or incomplete snapshot with a confirmed ID; the rest is listed
with its reason); 1 failed (no unit stored data, the run could not start, or the selection was empty with an issue).
An empty selection without an issue is incomplete.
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

PROTOCOL = "2025-06-18"
EXIT_STATUS = {"complete": 0, "incomplete": 2, "failed": 1}
MAX_PAGES = 64
MAX_RETRY_SECONDS = 120
STATE_TIMEOUT_SECONDS = 45
STATE_HTTP_MARGIN_SECONDS = 25
CONFIG_HTTP_SECONDS = 700
CONFIG_RETRY_SECONDS = 30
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


class GatewayError(ValueError):
    pass


class CallFailed(GatewayError):
    """A call without a usable result. `effect` is "none" (it did not run or reported its failure) or "unknown"."""

    def __init__(self, effect, retry_after=None):
        super().__init__("page_refused" if effect == "none" else "effect_unknown")
        self.effect = effect
        self.retry_after = retry_after  # seconds, only when the gateway allows an automatic retry

    @property
    def reason(self):
        return str(self)


class InvalidResponse(GatewayError):
    """A reply that does not match its request; nothing in it is counted."""

    reason = "invalid_response"


def _http_failure(error):
    """Classify a failed HTTP exchange by what the gateway reported about the operation."""
    if isinstance(error, (httpx.ConnectError, httpx.ConnectTimeout, httpx.UnsupportedProtocol)):
        return CallFailed("none")  # the request was never delivered
    if isinstance(error, httpx.HTTPStatusError):
        response = error.response
        try:
            body = response.json()
        except ValueError:
            body = None
        if isinstance(body, dict) and body.get("operation_may_have_completed") is False:
            retry = None
            if body.get("automatic_retry") is True:
                header = response.headers.get("Retry-After", "")
                # A wait over MAX_RETRY_SECONDS is not shortened: the call is not repeated in this run.
                retry = int(header) if header.isdigit() else BUSY_RETRY_SECONDS
                if retry > MAX_RETRY_SECONDS:
                    retry = None
            return CallFailed("none", retry)
        if 400 <= response.status_code < 500:
            return CallFailed("none")  # the gateway refuses a request it cannot accept before running it
    return CallFailed("unknown")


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
            payload = response.json()
        except ValueError:
            raise CallFailed("unknown") from None
        if not isinstance(payload, dict) or payload.get("id") != request["id"]:
            raise CallFailed("unknown")
        if not isinstance(payload.get("result"), dict):
            raise CallFailed("none")  # a JSON-RPC error: the call was refused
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
                if attempt == 1 and error.effect == "none" and error.retry_after is not None:
                    self.sleep(error.retry_after)
                    continue
                raise
            break
        structured = result.get("structuredContent")
        if result.get("isError") or not isinstance(structured, dict):
            raise CallFailed("unknown")  # a tool error may follow stored snapshots
        return structured


def _text(value):
    return isinstance(value, str) and bool(value)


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


def _checked_unit(unit, kinds, seen_ids):
    """One unit of a reply: the requested kind, a known status and, for stored data, a confirmed write."""
    if not isinstance(unit, dict) or not _text(unit.get("kind")) or not _known(unit.get("status"), UNIT_STATUSES):
        raise InvalidResponse
    if kinds is not None and unit["kind"] not in kinds:
        raise InvalidResponse
    _checked_names(unit)
    identity = unit.get("snapshot_id")
    if identity is not None:
        if not isinstance(identity, str) or SNAPSHOT_ID["state"].fullmatch(identity) is None or identity in seen_ids:
            raise InvalidResponse
        seen_ids.add(identity)
    entry = {name: unit[name] for name in ("kind", "managed_switch", "status", "snapshot_id", "reason") if name in unit}
    if unit["status"] in DATA_UNITS and identity is None:
        # The Helper names the stored snapshot of every unit it stored; without it the write is not confirmed.
        entry.update(status="failed", reason="unconfirmed_write")
    entry["trend"] = entry["status"] in COMPLETE_UNITS
    return entry


def _state_page(page, arguments, seen_ids, key=None):
    """Check one history_capture reply against its request and return (units, targets, pending, issues, next_after).

    `key` is the (target, kind, managed switch) of a continuation; a page of the selection has none. Raises
    CallFailed when the Helper reports the call as failed (ok=false), InvalidResponse when the reply does not match.
    """
    if page.get("ok", True) is not True or page.get("status") == "failed":
        # A call that ran answers complete or partial (a page whose every target failed is partial); a page that
        # reports itself as failed is taken as a call that did not run.
        raise CallFailed("none")
    if page.get("status") not in (None, "complete", "partial"):
        raise InvalidResponse
    selection = page.get("selection")
    devices = page.get("devices", [])
    waiting = page.get("pending", [])
    if not isinstance(selection, dict) or not isinstance(devices, list) or not isinstance(waiting, list):
        raise InvalidResponse
    after = arguments.get("after")
    requested = set(arguments["targets"]) if "targets" in arguments else None
    kinds = named = None
    if "kinds" in arguments:
        named = set(arguments["kinds"]) - {DEFAULT_ALIAS}
        kinds = named | set(DEFAULT_KINDS) if DEFAULT_ALIAS in arguments["kinds"] else named
    issues = set()
    if selection.get("unverified"):
        issues.add("group_unverified")
    units, targets, pending, names = {}, {}, [], []
    for device in devices:
        if not isinstance(device, dict) or not _text(device.get("target")):
            raise InvalidResponse
        target = device["target"]
        if (requested is not None and target not in requested) or (after is not None and target <= after) \
                or (names and target <= names[-1]) or not _known(device.get("status", "complete"), TARGET_STATUSES):
            raise InvalidResponse  # an unrelated, repeated or out-of-order target
        if device.get("reason") is not None and not _text(device["reason"]):
            raise InvalidResponse
        names.append(target)
        device_units, required = device.get("units", []), device.get("missing", [])
        if not isinstance(device_units, list) or not isinstance(required, list):
            raise InvalidResponse
        listed = []
        accounted = {item["kind"] for item in waiting if isinstance(item, dict) and item.get("target") == target
                     and _text(item.get("kind"))}
        for unit in device_units:
            entry = _checked_unit(unit, kinds, seen_ids)
            if key is not None and _unit_key(target, entry) != key:
                raise InvalidResponse  # a continuation answers its own unit only
            if _unit_key(target, entry) in units:
                raise InvalidResponse  # one reply reports a unit once; a continuation repeats it in its own reply
            accounted.add(entry["kind"])
            units[_unit_key(target, entry)] = {"target": target, **entry}
            listed.append(units[_unit_key(target, entry)])
        for item in required:
            if not isinstance(item, dict):
                raise InvalidResponse
            _checked_names(item)
            if item.get("required") is not True or not _text(item.get("kind")):
                continue
            accounted.add(item["kind"])
            unit_key = _unit_key(target, item)
            if key is not None and unit_key != key:
                continue
            # An explicitly selected unit that is not measured: never dropped from the run's result.
            units[unit_key] = {"target": target, "status": "failed", **{
                name: item[name] for name in ("kind", "managed_switch", "reason") if name in item}, "trend": False}
            listed.append(units[unit_key])
        status = device.get("status")
        if named is not None and status != "failed" and not named <= accounted:
            # The Helper reports every kind named in the request as a unit, as pending or as a required missing unit;
            # only a failed target may stop before it.
            raise InvalidResponse
        if not listed:
            targets[target] = {"target": target, "status": "failed", "reason": device.get("reason") or "no_units"}
        elif status in ("failed", "partial") and all(unit["status"] in COMPLETE_UNITS for unit in listed):
            # The target itself did not complete although every unit it lists is stored: a partial target, not a
            # partial unit.
            targets[target] = {"target": target, "status": status, "reason": device.get("reason") or "target_" + status}
    for item in waiting:
        if not isinstance(item, dict) or item.get("target") not in names or not _text(item.get("kind")) \
                or (kinds is not None and item["kind"] not in kinds):
            raise InvalidResponse
        _checked_names(item)
        _wait(item.get("retry_after_seconds"))
        if key is not None and _unit_key(item["target"], item) != key:
            raise InvalidResponse
        pending.append(item)
    next_after = selection.get("next_after")
    remaining = selection.get("remaining", 0)
    if type(remaining) is not int or remaining < 0 or "next_after" not in selection:
        raise InvalidResponse
    if next_after is not None:
        # The cursor continues after the last target of this page, and only a page of the selection has one.
        if key is not None or not names or next_after != names[-1]:
            raise InvalidResponse
    elif remaining:
        raise InvalidResponse
    return units, targets, pending, issues, next_after


def _merge(units, found):
    """Keep a captured unit; any other result replaces an earlier one of the same unit."""
    for key, unit in found.items():
        if units.get(key, {}).get("status") not in COMPLETE_UNITS:
            units[key] = unit


def _stop(issues, error):
    issues.add(error.reason)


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
    position = {"pages": 0, "next_after": None, "complete": False}
    covered = []
    after = None
    for _ in range(MAX_PAGES):
        arguments = {**selection, "timeout_seconds": STATE_TIMEOUT_SECONDS, **({"after": after} if after else {})}
        try:
            page = helper.call("history_capture", arguments, timeout)
            found, failed_targets, waiting, page_issues, after = _state_page(page, arguments, set(seen_ids))
        except (CallFailed, InvalidResponse) as error:
            # Keep what earlier pages confirmed; the next run starts again (a call with an unknown effect is never
            # repeated: its snapshots, if any, are found by history_changes).
            _stop(issues, error)
            break
        seen_ids.update(unit["snapshot_id"] for unit in found.values() if unit.get("snapshot_id"))
        covered.extend(target for target, *_ in found)
        covered.extend(failed_targets)
        _merge(units, found)
        targets.update(failed_targets)
        issues.update(page_issues)
        pending.extend(waiting)
        position["pages"] += 1
        position["next_after"] = after
        if not after:
            position["complete"] = True
            break
    else:
        issues.add("page_limit")
    if position["complete"] and "targets" in selection:
        for target in set(selection["targets"]) - set(covered):
            targets[target] = {"target": target, "status": "failed", "reason": "target_missing"}
    if issues & STOPPED:
        # The run stopped: pending units are not continued.
        for item in pending:
            key = _unit_key(item["target"], item)
            if units.get(key, {}).get("status") not in COMPLETE_UNITS:
                units.setdefault(key, _pending_unit(item, key))["reason"] = item.get("reason") or "pending"
        pending = []
    retry = {}
    for item in pending:
        key = _unit_key(item["target"], item)
        units.setdefault(key, _pending_unit(item, key))
        if units[key].get("status") in COMPLETE_UNITS:
            continue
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
                found, failed_targets, waiting, page_issues, _ = _state_page(page, arguments, set(seen_ids), key)
            except (CallFailed, InvalidResponse) as error:
                _stop(issues, error)
                units[key]["reason"] = error.reason
                continue
            seen_ids.update(unit["snapshot_id"] for unit in found.values() if unit.get("snapshot_id"))
            _merge(units, found)
            targets.update(failed_targets)
            issues.update(page_issues)
            if units[key].get("status") in COMPLETE_UNITS:
                continue
            for item in waiting:
                units[key]["reason"] = item.get("reason") or units[key]["reason"]
                _retry_after(retry, key, item)
    return {"units": list(units.values()), "targets": list(targets.values()), "issues": sorted(issues),
            "position": position}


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
        return sorted(set(args.target))
    status = helper.call("helper_status", {}, 30)
    aliases = status.get("aliases")
    if not isinstance(aliases, list):
        raise GatewayError("helper_status lists no targets")
    return sorted(alias for alias in aliases if isinstance(alias, str))


def _config_scope(scope, target):
    """(inventory groups, config access, platform) of a target_scope reply for this target."""
    # null means empty as in 1.0.24 (the Helper omits these members instead); any other type is invalid.
    groups = scope.get("inventory_groups")
    groups = [] if groups is None else groups
    inventory = scope.get("read_inventory")
    inventory = {} if inventory is None else inventory
    access = inventory.get("config_access") if isinstance(inventory, dict) else False
    access = [] if access is None else access
    if scope.get("target", target) != target or not isinstance(groups, list) or not isinstance(access, list) \
            or not all(isinstance(group, str) for group in groups):
        raise InvalidResponse
    return groups, access, scope.get("ssh_platform")


def _config_outcome(result, target, seen_ids):
    """The unit status of a config_backup reply: ok, incomplete or failed with its reason."""
    if result.get("target") != target:
        raise InvalidResponse  # a backup of another (or an unnamed) target
    status = result.get("status")
    if status in ("ok", "complete", "incomplete"):
        identity = result.get("snapshot_id")
        if result.get("ok") is not True:
            raise InvalidResponse  # a stored status with ok=false
        if not isinstance(identity, str) or SNAPSHOT_ID["config"].fullmatch(identity) is None or identity in seen_ids:
            return {"status": "failed", "reason": "unconfirmed_write"}
        seen_ids.add(identity)
        return {"status": "incomplete" if status == "incomplete" else "ok", "snapshot_id": identity,
                **({"reason": result["reason"]} if _text(result.get("reason")) else {})}
    if status != "failed" or result.get("ok", False) is not False:
        raise InvalidResponse
    reason = result.get("reason") or result.get("error_code")
    return {"status": "failed", "reason": reason if _text(reason) else "backup_failed"}


def capture_config(helper, args, sleep=time.sleep):
    units, seen_ids = [], set()
    groups = set(args.inventory_group or ())
    for target in _config_targets(helper, args):
        unit = {"target": target, "kind": "config"}
        try:
            scope_groups, access, platform = _config_scope(helper.call("target_scope", {"target": target}, 30), target)
        except InvalidResponse:
            units.append({**unit, "status": "failed", "reason": "invalid_response"})
            continue
        except (httpx.HTTPError, GatewayError):
            units.append({**unit, "status": "failed", "reason": "target_scope_unavailable"})
            continue
        if groups and not groups.intersection(scope_groups):
            continue
        if "read" not in access or "compare" not in access or not isinstance(platform, str):
            units.append({**unit, "status": "failed", "reason": "policy_scope"})
            continue
        for attempt in (1, 2):
            try:
                result = helper.call("config_backup", {"target": target, "platform": platform}, CONFIG_HTTP_SECONDS)
                if result.get("status") == "failed" and "capture_busy" in (result.get("reason"),
                                                                            result.get("error_code")):
                    # Another backup of this target holds its slot: nothing was stored, a later attempt is safe.
                    wait = _wait(result.get("retry_after_seconds"))
                    if attempt == 1:
                        sleep(min(CONFIG_RETRY_SECONDS if wait is None else wait, MAX_RETRY_SECONDS))
                        continue
                outcome = _config_outcome(result, target, seen_ids)
            except (CallFailed, InvalidResponse) as error:
                outcome = {"status": "failed", "reason": error.reason}
            break
        units.append({**unit, **outcome})
    return {"units": units}


def summary(units, targets=(), issues=()):
    """complete: every unit stored complete and nothing else is open; incomplete: at least one unit stored data
    (or an empty selection without an issue); failed: no unit stored data."""
    stored = [unit for unit in units if unit.get("status") in DATA_UNITS and unit.get("snapshot_id")]
    if units and len(stored) == len(units) and not targets and not issues \
            and all(unit["status"] in COMPLETE_UNITS for unit in units):
        return "complete"
    if stored or not (units or targets or issues):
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
        units, targets, issues = outcome["units"], outcome.get("targets", []), outcome.get("issues", [])
        result.update(status=summary(units, targets, issues), units=units)
        if args.kind == "state":
            result.update(targets=targets, issues=issues, position=outcome["position"])
    except (httpx.HTTPError, InputError, OSError, ValueError):
        result["reason"] = "gateway_unavailable"
    print(json.dumps(result, allow_nan=False))
    return EXIT_STATUS[result["status"]]
