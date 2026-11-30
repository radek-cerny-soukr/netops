"""Operator CLI that stores state snapshots or configuration backups through the public Helper endpoint.

A host timer runs it (state every 15 minutes, config daily; recipe in components/netops-helper/docs/history.md);
the Helper has no scheduler of its own. Two runs of the same kind never overlap: a run holds an exclusive lock
(`--lock-file`, default in $XDG_RUNTIME_DIR or the temporary directory) and a second run exits as failed with
`capture_running` without calling the Helper.

`--kind state` calls history_capture over every page of the authorized selection. A unit counts as captured only
with a stored ok/empty snapshot; a unit the Helper reports in `missing` as required (an explicitly named kind or
switch, or a step over the per-target cap) and a page whose group selection could not be verified make the run
incomplete. Units that stopped on the per-target read budget (read_limit), the rate limit or the deadline are
continued by their exact (target, kind, managed switch) in rounds until they are captured: a unit pending again goes
to the next round, at most MAX_RETRIES continuation calls and MAX_RETRY_WAIT_SECONDS of waiting per run (then
`retry_limit`); units already captured keep their result. A rate-limited unit is retried when the Helper asks to
wait at most 120 seconds. A target that the Helper reports as failed or partial makes the run incomplete even when
every unit it lists was stored.
`--kind config` calls config_backup for every selected target whose policy allows configuration read and compare.
Exit status: 0 complete, 2 incomplete, 1 failed.
"""
from __future__ import annotations

import fcntl
import itertools
import json
import os
import ssl
import tempfile
import time
from urllib.parse import urlsplit

import httpx

from netops_core.inputs import InputError, read_regular

PROTOCOL = "2025-06-18"
EXIT_STATUS = {"complete": 0, "incomplete": 2, "failed": 1}
MAX_PAGES = 64
MAX_RETRY_SECONDS = 120
STATE_TIMEOUT_SECONDS = 45
STATE_HTTP_MARGIN_SECONDS = 25
CONFIG_HTTP_SECONDS = 700
CONFIG_RETRY_SECONDS = 30
COMPLETE_UNITS = frozenset({"ok", "empty"})
RETRY_REASONS = frozenset({"read_limit", "rate_limited", "timeout"})
MAX_RETRIES = 64
# Seconds a run may wait in total for rate-limited continuations (it stays inside a 15-minute timer interval).
MAX_RETRY_WAIT_SECONDS = 600


class GatewayError(ValueError):
    pass


class HelperClient:
    """Minimal MCP client of the public HTTPS endpoint (JSON responses, no progress stream)."""

    def __init__(self, client, endpoint):
        self.client = client
        self.endpoint = endpoint
        self.ids = itertools.count(1)
        self.session_headers = {"MCP-Protocol-Version": PROTOCOL}

    def _request(self, method, params=None, *, notification=False, timeout=None):
        request = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            request["params"] = params
        if not notification:
            request["id"] = next(self.ids)
        response = self.client.post(self.endpoint, json=request, headers=self.session_headers,
                                    **({"timeout": timeout} if timeout is not None else {}))
        response.raise_for_status()
        if notification:
            return None, response
        payload = response.json()
        if not isinstance(payload, dict) or payload.get("id") != request["id"]:
            raise GatewayError("invalid MCP response")
        if not isinstance(payload.get("result"), dict):
            raise GatewayError("refused")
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
        result, _ = self._request("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)
        structured = result.get("structuredContent")
        if result.get("isError") or not isinstance(structured, dict):
            raise GatewayError("tool_error")
        return structured


def _unit_key(target, unit):
    return target, unit.get("kind"), unit.get("managed_switch")


def _state_page_units(page):
    units, pending = {}, []
    selection = page.get("selection") if isinstance(page.get("selection"), dict) else {}
    if selection.get("unverified"):
        units[("", "selection", None)] = {"target": "", "status": "failed", "reason": "group_unverified"}
    for device in page.get("devices") or ():
        target = device.get("target") if isinstance(device, dict) else None
        if not isinstance(target, str):
            continue
        device_units = [unit for unit in device.get("units") or () if isinstance(unit, dict)]
        required = [item for item in device.get("missing") or ()
                    if isinstance(item, dict) and item.get("required") is True and isinstance(item.get("kind"), str)]
        if not device_units and not required:
            units[(target, None, None)] = {"target": target, "status": "failed",
                                           "reason": device.get("reason") or "no_units"}
        for unit in device_units:
            units[_unit_key(target, unit)] = {"target": target, **{
                name: unit[name] for name in ("kind", "managed_switch", "status", "snapshot_id", "reason")
                if name in unit}}
        for item in required:
            # An explicitly selected unit that is not measured: never dropped from the run's result.
            units[_unit_key(target, item)] = {"target": target, "status": "failed", **{
                name: item[name] for name in ("kind", "managed_switch", "reason") if name in item}}
        listed = [units[_unit_key(target, unit)] for unit in device_units] + [
            units[_unit_key(target, item)] for item in required]
        status = device.get("status")
        if listed and status in ("failed", "partial") and all(unit.get("status") in COMPLETE_UNITS for unit in listed):
            # The target itself did not complete (failed or partial) although every unit it lists is stored:
            # the run is not complete, whatever units were captured before.
            units[(target, None, None)] = {"target": target, "status": "failed",
                                           "reason": device.get("reason") or "target_" + status}
    for item in page.get("pending") or ():
        if isinstance(item, dict) and isinstance(item.get("target"), str) and isinstance(item.get("kind"), str):
            pending.append(item)
    return units, pending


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
    units, pending, after = {}, [], None
    for _ in range(MAX_PAGES):
        arguments = {**selection, "timeout_seconds": STATE_TIMEOUT_SECONDS, **({"after": after} if after else {})}
        page = helper.call("history_capture", arguments, timeout)
        found, waiting = _state_page_units(page)
        _merge(units, found)
        pending.extend(waiting)
        after = (page.get("selection") or {}).get("next_after")
        if not after:
            break
    else:
        units[("", None, None)] = {"target": "", "status": "failed", "reason": "page_limit"}
    retry = {}
    for item in pending:
        key = _unit_key(item["target"], item)
        units.setdefault(key, {"target": item["target"], "kind": item["kind"],
                               **({"managed_switch": key[2]} if key[2] else {}),
                               "status": "failed", "reason": item.get("reason") or "pending"})
        if units[key].get("status") in COMPLETE_UNITS:
            continue
        units[key]["reason"] = item.get("reason") or units[key].get("reason") or "pending"
        _retry_after(retry, key, item)

    # Continue every pending unit by its exact (target, kind, serial) until it is captured, stops for another
    # reason or the run has made MAX_RETRIES continuation calls; a unit pending again (read_limit, timeout, or
    # rate_limited with a wait of at most MAX_RETRY_SECONDS) goes to the next round.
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
            if calls >= MAX_RETRIES:
                units[key]["reason"] = "retry_limit"
                continue
            calls += 1
            target, kind, serial = key
            arguments = {**selection, "targets": [target], "kinds": [kind], "timeout_seconds": STATE_TIMEOUT_SECONDS,
                         "managed_switches": [serial] if serial else []}
            try:
                page = helper.call("history_capture", arguments, timeout)
            except (httpx.HTTPError, GatewayError):
                continue
            found, waiting = _state_page_units(page)
            found = {name: unit for name, unit in found.items() if name in (key, (target, None, None))}
            _merge(units, found)
            if units[key].get("status") in COMPLETE_UNITS:
                continue
            for item in waiting:
                if _unit_key(item["target"], item) == key:
                    units[key]["reason"] = item.get("reason") or units[key]["reason"]
                    _retry_after(retry, key, item)
                    break
    return list(units.values())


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


def capture_config(helper, args, sleep=time.sleep):
    units = []
    groups = set(args.inventory_group or ())
    for target in _config_targets(helper, args):
        unit = {"target": target, "kind": "config"}
        try:
            scope = helper.call("target_scope", {"target": target}, 30)
        except (httpx.HTTPError, GatewayError):
            units.append({**unit, "status": "failed", "reason": "target_scope_unavailable"})
            continue
        if groups and not groups.intersection(scope.get("inventory_groups") or ()):
            continue
        access = (scope.get("read_inventory") or {}).get("config_access") or ()
        platform = scope.get("ssh_platform")
        if "read" not in access or "compare" not in access or not isinstance(platform, str):
            units.append({**unit, "status": "failed", "reason": "policy_scope"})
            continue
        for attempt in (1, 2):
            try:
                result = helper.call("config_backup", {"target": target, "platform": platform}, CONFIG_HTTP_SECONDS)
            except (httpx.HTTPError, GatewayError):
                result = {"status": "failed", "reason": "gateway_unavailable"}
            if attempt == 1 and result.get("reason") == "capture_busy":
                sleep(min(int(result.get("retry_after_seconds") or CONFIG_RETRY_SECONDS), MAX_RETRY_SECONDS))
                continue
            break
        units.append({**unit, "status": "ok" if result.get("status") == "ok" else "failed",
                      **{name: result[name] for name in ("snapshot_id", "reason") if name in result}})
    return units


def summary(units):
    if not units:
        return "incomplete"
    complete = [unit for unit in units if unit.get("status") in COMPLETE_UNITS]
    if len(complete) == len(units):
        return "complete"
    return "incomplete" if complete else "failed"


def _client(args, timeout):
    parts = urlsplit(args.endpoint)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.path != "/mcp" or parts.query or parts.fragment):
        raise ValueError("invalid NetOps endpoint")
    token = read_regular(args.token_file, 256).decode("ascii").strip()
    if len(token) < 32 or not token.isascii() or any(char.isspace() for char in token):
        raise ValueError("invalid NetOps token")
    return httpx.Client(verify=ssl.create_default_context(cafile=args.ca), trust_env=False, timeout=timeout, headers={
        "Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream",
    })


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
            helper = HelperClient(client, args.endpoint)
            helper.initialize()
            units = (capture_config if args.kind == "config" else capture_state)(helper, args, sleep)
        result.update(status=summary(units), units=units)
    except (httpx.HTTPError, InputError, OSError, ValueError):
        result["reason"] = "gateway_unavailable"
    print(json.dumps(result, allow_nan=False))
    return EXIT_STATUS[result["status"]]
