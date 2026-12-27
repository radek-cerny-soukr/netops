import asyncio
from collections import defaultdict
import contextvars
import contextlib
from contextlib import nullcontext
import importlib
import json
import os
import sys
import threading
import time
import uuid
from . import __version__
from .capture import ADMISSION_REASONS, CAPTURE_TOOLS, refusal_meta
from .files import MAX_MESSAGE, RUNTIME, STATE, TARGET_LOCK_DIR, TARGET_LOCK_GID, TARGET_LOCK_ROLES, UIDS, read_private
from .ipc import peer_uid
from .bootstrap import role_environment
from netops_core import tools as core_tools
from netops_core.tools import PROGRESS_TOOLS
from .state import AUDITOR_DEFAULTS, admin_devices, auditor_settings
from .redaction import placeholder_paths, redact

# The worker owns these calls until their pending requests have been cleared.
OWNED_TOOLS = core_tools.MULTI_TARGET_PROGRESS | {"config_backup"}
CANCELLABLE_TOOLS = OWNED_TOOLS
# Helper waits at most 45 seconds for the shared slot, or less if timeout_seconds is shorter.
# A request whose wait expires is refused with ROLE_BUSY and never runs.
# The worker subtracts the wait only from an integer overview_plan.remaining_ms.
QUEUE_WAIT_SECONDS = 45
ROLE_BUSY = "Role is busy; the request waited too long for capacity and was not executed; retry later"

class _Dropped(Exception):
    """The queued request is not run: its wait ran out (refused) or the gateway closed the connection (not refused)."""
    def __init__(self, refused):
        super().__init__()
        self.refused = refused

def _queue_wait(message):
    arguments = message.get("arguments") if message.get("action") == "call" else None
    limit = arguments.get("timeout_seconds") if isinstance(arguments, dict) else None
    if type(limit) in (int, float) and 0 < limit < QUEUE_WAIT_SECONDS:
        return limit
    return QUEUE_WAIT_SECONDS

@contextlib.asynccontextmanager
async def _slot(lock, reader, wait):
    """Hold lock for the body after waiting at most wait seconds; a closed gateway connection ends the wait too."""
    waiting = asyncio.create_task(lock.acquire())
    disconnect = asyncio.create_task(reader.read(1))
    def held():
        # a cancelled acquire never holds the lock
        return waiting.done() and not waiting.cancelled() and waiting.exception() is None
    # one protected block: whatever ends the wait or the body (a cancelled handler too), a held lock is released
    try:
        try:
            await asyncio.wait((waiting, disconnect), timeout=wait, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in (waiting, disconnect):
                task.cancel()
            await asyncio.gather(waiting, disconnect, return_exceptions=True)
        # a read that was still pending when cancelled means the gateway connection is open
        connected = disconnect.cancelled()
        if not held():
            raise _Dropped(refused=connected)
        if not connected:
            raise _Dropped(refused=False)
        yield
    finally:
        if held():
            lock.release()

def progress_line(done, total, text):
    return json.dumps({"progress": {"progress": done, "total": total, "message": text}}, separators=(",", ":")).encode() + b"\n"
ROLE_SERVERS = {
    "helper": lambda: importlib.import_module("netops_helper.server"),
    "auditor": lambda: importlib.import_module("netops_auditor.mcp_server"),
    "admin": lambda: importlib.import_module("netops_admin.mcp_server"),
}

async def _owned_thread(function, *args):
    context = contextvars.copy_context()
    future = asyncio.get_running_loop().run_in_executor(None, context.run, function, *args)
    cancelled = False
    while not future.done():
        try:
            await asyncio.wait((future,))
        except asyncio.CancelledError:
            cancelled = True
    result = future.result()
    if cancelled:
        raise asyncio.CancelledError()
    return result

def _redacted_result(result, secrets, metadata=None, helper_tool=None):
    # Page metadata (hash, sizes, offsets, completion) is engine-computed, not device text; it is
    # kept out of the redaction and put back unchanged.
    restore = None
    if metadata is not None:
        result, restore = core_tools.strip_page_metadata(result, metadata)
    restore_log = None
    if helper_tool is not None:
        from netops_helper.device_logs import strip_log_output
        result, restore_log = strip_log_output(result, helper_tool, secrets)
    cleaned, paths = redact(result, secrets)
    if restore is not None:
        cleaned = restore(cleaned)
    if restore_log is not None:
        cleaned = restore_log(cleaned)
    if helper_tool is not None:
        # The Helper masks device text before this layer (and its logs bypass it): its placeholders are redactions
        # of this response too.
        paths += [path for path in placeholder_paths(cleaned) if path not in paths]
    cleaned.setdefault("_meta", {})["netops/redactions"] = paths
    return cleaned

def _encode_response(response):
    return json.dumps(response, separators=(",", ":")).encode() + b"\n"


def _admission_meta(name, error, size):
    """Only for proxy.request errors, before any dispatch to the tool server."""
    from netops_helper.proxy import MAX_REQUEST_BYTES

    if name not in CAPTURE_TOOLS:
        return {}
    data = error.get("data", {})
    category = data.get("category") if isinstance(data, dict) else None
    if category is None:
        category = {-32700: "message_size_limit" if size > MAX_REQUEST_BYTES else "invalid_request",
                    -32600: "invalid_request",
                    -32602: "invalid_params"}.get(error.get("code"))
    if category == "rate_limit":
        category = "rate_limited"
    if isinstance(category, str) and category in ADMISSION_REASONS:
        return refusal_meta(name, category)
    return {}


def _pagination_refusal(error):
    """Find a page refusal or snapshot mismatch in the __cause__/__context__ graph of error.

    The type decides. A fallback accepts only an exception whose whole text is one of the fixed
    refusal messages (a wrapper that drops the cause); a longer or different text never matches.
    """
    from netops_helper.engine import PaginationRefused, SnapshotIncomparable, _PAGINATION_CODES, _pagination_refused
    pending, seen, exact = [error], set(), None
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, (PaginationRefused, SnapshotIncomparable)):
            return current
        if exact is None:
            try:
                text = str(current)
            except Exception:
                text = None
            exact = text if text in _PAGINATION_CODES else None
        pending += [current.__context__, current.__cause__]
    return None if exact is None else _pagination_refused(exact)

_CONFIGURATION_FAILURES = {
    'configuration object not found; output withheld': (
        'object-not-found', 'The requested configuration object was not found',
        'Check the object name and configuration section.'),
    'configuration object not visible in show; retry with include_defaults=true': (
        'object-not-visible', 'The requested object was not visible in the configuration view',
        'Retry with include_defaults=true to include built-in objects.'),
    'configuration stream-incomplete; output withheld': (
        'stream-incomplete', 'The configuration output ended before its completion could be verified',
        'Retry the capture and check the device connection if the problem persists.'),
    'configuration redaction-unverifiable; output withheld': (
        'redaction-unverifiable', 'Configuration redaction could not be verified; output withheld',
        'The configuration syntax could not be safely redacted; no snapshot or partial output was published.'),
    'configuration capture-limit-exceeded; output withheld': (
        'capture-limit-exceeded', 'Configuration capture exceeded its limit; output withheld',
        'Request a narrower section or ask the operator to review configuration capture limits; no snapshot or partial output was published.'),
    'configuration device-refused during capture; output withheld': (
        'device-refused', 'Configuration capture was refused by the device; output withheld',
        'Ask the operator to check device read permissions and command support; no snapshot or partial output was published.'),
    'configuration read refused; output withheld': (
        'read-refused', 'Configuration read was refused; output withheld',
        'Ask the operator to check read permissions and command support for the requested section; no snapshot or partial output was published.'),
}


def _error_chain(error):
    pending, seen = [error], set()
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        pending += [current.__cause__, current.__context__]


def _configuration_refusal(error):
    """Accept only complete, fixed safe messages, including through MCP wrappers."""
    for current in _error_chain(error):
        failure = _CONFIGURATION_FAILURES.get(str(current))
        if failure is not None:
            return failure
    return None


def _helper_refusal(error, tool):
    from netops_helper.auth import EgressScopeError

    if any(isinstance(current, EgressScopeError) for current in _error_chain(error)):
        return (EgressScopeError.error_code, "The requested operation is outside the target egress scope.",
                "Check the target's enrolled egress policy.")
    return _configuration_refusal(error) if tool == "config_read" else None


def _page_changes(result, page):
    """Names of the page fields whose final value differs from the engine page, in either representation."""
    def differing(document):
        if not isinstance(document, dict):
            return list(page)
        return [name for name, value in page.items()
                if name not in document or type(document[name]) is not type(value) or document[name] != value]
    changed = differing(result.get("structuredContent"))
    for item in result.get("content") or ():
        if isinstance(item, dict) and item.get("type") == "text":
            try:
                decoded = json.loads(item.get("text"))
            except (TypeError, ValueError):
                decoded = None
            changed += differing(decoded)
    return sorted(set(changed))

def _page_withheld_result(changed, size="max_bytes"):
    payload = {"ok": False, "error_code": "page_changed_by_redaction", "restart_offset": 0, "changed_fields": changed,
               "error": "Output redaction changed this page or its content_sha256, size, offset or completion fields after they were computed, so the page was withheld; restart at offset 0, with a different " + size + " if the page text changed"}
    return {"content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"))}], "structuredContent": payload, "isError": True, "_meta": {}}

def _pagination_refusal_result(refusal):
    payload = {"ok": False, "error_code": refusal.code, "error": str(refusal)}
    if refusal.restartable:
        payload["restart_offset"] = 0
    return {"content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"))}], "structuredContent": payload, "isError": True, "_meta": {}}

def _firmware_response(response, finish):
    """Add observations after the normal Helper refusal or result has been built."""
    if "error" in response:
        response["error"] = finish(response["error"])
        return
    result = response["result"]
    document = result.get("structuredContent")
    original = document if isinstance(document, dict) else {}
    updated = finish(original)
    if updated is original:
        return
    result["structuredContent"] = updated
    for item in result["content"]:
        if item.get("type") != "text":
            continue
        try:
            decoded = json.loads(item["text"])
        except (ValueError, RecursionError):
            continue
        if decoded == original:
            item["text"] = json.dumps(updated, separators=(",", ":"))
            return
    result["content"].append({"type": "text", "text": json.dumps({"warnings": updated["warnings"]})})


class HelperBridge:
    def __init__(self):
        from netops_helper import proxy
        from netops_core import vault
        class LocalProxy(proxy.Proxy):
            def __init__(self):
                super().__init__()
                self.emitted = None
            def _emit(self, value):
                self.emitted = value
            def _vault(self, names=None):
                return vault.load(STATE / "helper" / "vault.json", names=names)
            def _load_egress_policy(self):
                return {"dns_resolvers": ["system"]}
        self.proxy = LocalProxy()

    async def tools(self, server):
        from netops_helper.proxy import PRIVATE_ARGUMENTS
        from netops_helper.registry import PACKAGES
        hidden = core_tools.unpublished(packages=PACKAGES)
        descriptors = [(tool.to_mcp_tool().model_dump(by_alias=True, exclude_none=True)) for tool in await server.list_tools()]
        descriptors = [descriptor for descriptor in descriptors if descriptor["name"] not in hidden]
        for descriptor in descriptors:
            schema = descriptor["inputSchema"]
            for private in PRIVATE_ARGUMENTS:
                schema.get("properties", {}).pop(private, None)
            schema["required"] = [item for item in schema.get("required", []) if item not in PRIVATE_ARGUMENTS]
            if descriptor["name"] in core_tools.STRICT_SCHEMA_TOOLS:
                schema["additionalProperties"] = False
        descriptors.append(self.proxy._target_scope_tool())
        return descriptors

    async def call(self, server, name, arguments, sink=None, waited=0.0):
        from netops_helper.strict_tools import strict_result
        if name == "ftp_list":
            return {"content": [{"type": "text", "text": "unencrypted_protocol: FTP/FTPS is unavailable in the SSH/HTTPS-only default profile"}], "isError": True}
        request_id = uuid.uuid4().hex
        request = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        self.proxy.emitted = None
        page = None
        selection_targets = None
        encoded_request = json.dumps(request).encode()
        if name in OWNED_TOOLS:
            try:
                forwarded = await _owned_thread(self.proxy.request, encoded_request)
            except asyncio.CancelledError:
                self.proxy._clear_pending(request_id)
                raise
        else:
            forwarded = self.proxy.request(encoded_request)
        if forwarded is None:
            response = self.proxy.emitted or {"error": {"message": "Request refused"}}
        else:
            params = json.loads(forwarded)["params"]
            plan = params["arguments"].get("overview_plan")
            if waited > 0 and isinstance(plan, dict) and type(plan.get("remaining_ms")) is int:
                # the time spent queued for the role slot is part of the request limit: the run gets what is left
                plan["remaining_ms"] = max(0, plan["remaining_ms"] - int(waited * 1000))
            if isinstance(plan, dict) and (rows := plan.get("rows")):
                selection_targets = [row["target"] for row in rows]
            from netops_core.firmware_warnings import firmware_result
            from netops_helper import progress

            with firmware_result() as finish:
                # The overview, history and topology readers still use Helper's progress context.
                if sink is not None:
                    reporting = core_tools.bind_transport(sink)
                    helper_reporting = progress.bind_transport(sink)
                try:
                    result = await server.call_tool(params["name"], params["arguments"])
                    structured = result.structured_content
                    metadata = core_tools.page_metadata(structured, name) if not result.is_error else None
                    if metadata is not None and isinstance(structured.get("untrusted_device_output"), str):
                        page = {**metadata, "untrusted_device_output": structured["untrusted_device_output"]}
                    elif metadata is not None and name in core_tools.HISTORY_PAGED_TOOLS:
                        # A structured store page has no device text field; its protocol metadata must survive too.
                        page = dict(metadata)
                    payload = {"content": [item.model_dump(by_alias=True, exclude_none=True) for item in result.content], "structuredContent": result.structured_content, "isError": result.is_error, "_meta": result.meta or {}}
                    response = {"jsonrpc": "2.0", "id": request_id, "result": payload}
                except asyncio.CancelledError:
                    self.proxy._clear_pending(request_id)
                    raise
                except Exception as error:
                    refusal = _pagination_refusal(error)
                    failure = _helper_refusal(error, name)
                    if failure is not None:
                        category, message, guidance = failure
                        response = {"jsonrpc": "2.0", "id": request_id, "error": {
                            "code": -32602, "message": message,
                            "data": {"category": category, "reason": category, "guidance": guidance}}}
                    elif refusal is None:
                        print("Helper operation failed: " + type(error).__name__, file=sys.stderr, flush=True)
                        response = {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32603, "message": "Role operation failed"}}
                    else:
                        response = {"jsonrpc": "2.0", "id": request_id, "result": _pagination_refusal_result(refusal)}
                finally:
                    if sink is not None:
                        progress.unbind_transport(helper_reporting)
                        core_tools.unbind_transport(reporting)
                _firmware_response(response, finish)
            transformed = self.proxy.response(json.dumps(response).encode())
            response = json.loads(transformed) if transformed else {"error": {"message": "Response refused"}}
        if "error" in response:
            error = response["error"]
            meta = _admission_meta(name, error, len(encoded_request)) if forwarded is None else {}
            return {"content": [{"type": "text", "text": json.dumps(error, separators=(",", ":"))}], "isError": True,
                    **({"_meta": meta} if meta else {}),
                    **({"structuredContent": error} if "warnings" in error else {})}
        result = response["result"]
        if name == "helper_status":
            payload = {"version": __version__, "transport": "HTTPS Streamable HTTP", **self.proxy._helper_status_payload()}
            payload = strict_result(name, arguments, payload) or payload
            result = {"content": [{"type": "text", "text": json.dumps(payload)}], "structuredContent": payload, "isError": False}
        metadata = core_tools.page_metadata(result.get("structuredContent"), name) if not result.get("isError") else None
        result = await _owned_thread(_redacted_result, result, (*self.proxy.session_secrets, *self.proxy.transport_secrets),
                                     metadata, name)
        if page is not None:
            changed = _page_changes(result, page)
            if changed:
                return _page_withheld_result(changed, "limit" if name in ("config_read", "config_diff", "config_drift") else "max_bytes")
        if selection_targets:
            # The gateway checks the effective mode of the targets actually selected by the proxy.
            result["_selection_targets"] = selection_targets
        return result

def _admin_configuration_refusal(module):
    try:
        module.configuration()
    except module.ConfigurationError:
        return {"content": [{"type": "text", "text": "admin_not_configured: Stop NetOps, run docker compose run --rm -T netops configure admin with the documented config/vault input, then start NetOps."}], "isError": True}
    return None


def _role_secrets(directory):
    from netops_core import vault

    path = directory / "vault.json"
    if not path.exists():
        return ()
    store = vault.load(path)
    return tuple(store.credential(item).use() for item in store.names())


def _auditor_refusal(reason):
    payload = {"ok": False, "reason": reason}
    return {"content": [{"type": "text", "text": json.dumps(payload)}],
            "structuredContent": payload, "isError": True}


def _log_delegated_collection_failure(error):
    # Exception messages, causes and locals may contain transport or vault data.
    print("Auditor delegated collection failed: " + type(error).__name__, file=sys.stderr, flush=True)


class _CollectionRevoked(Exception):
    pass


async def _auditor_call(module, directory, name, arguments, raw_grant, grant_key, collection_locks, *,
                        security_modes=None):
    from .auditor_delegation import Grant, PROFILE_DIR, lookup, profile_paths

    grant = None if raw_grant is None else Grant(**raw_grant)
    if grant is None:
        if name == module.DELEGATED_TOOL_NAME:
            return _auditor_refusal(module.COLLECTION_DENIED)
        with module.disclosure_scope(security_modes):
            output = await module.mcp.call_tool(name, arguments)
            return await _auditor_result(output, directory, name)
    scoped_directory = directory / PROFILE_DIR / grant.profile
    from netops_auditor import inventory
    inventory_path, vault_path, store_path = profile_paths(scoped_directory)
    collecting = name == module.DELEGATED_TOOL_NAME
    if collecting and not grant.collect:
        return _auditor_refusal(module.COLLECTION_DENIED)
    try:
        devices = frozenset(entry.name for entry in inventory.load(inventory_path))
        settings = module.configuration() if collecting else None
    except Exception as error:
        if not collecting:
            raise
        _log_delegated_collection_failure(error)
        return _auditor_refusal(module.COLLECTION_FAILED)

    def authorize():
        try:
            current_grant = lookup(grant_key)
        except (OSError, ValueError, TypeError, RecursionError) as error:
            _log_delegated_collection_failure(error)
            raise _CollectionRevoked from None
        if current_grant != grant:
            raise _CollectionRevoked

    def collect_device(device):
        if not collection_lock.acquire(blocking=False):
            return {"ok": False, "reason": module.COLLECTION_IN_PROGRESS}
        try:
            from netops_auditor import cli
            return cli.collect_for_delegate(inventory_path, vault_path, store_path,
                                            settings.tenant, settings.platform, device, authorize=authorize,
                                            security_modes=security_modes)
        except _CollectionRevoked:
            return {"ok": False, "reason": module.COLLECTION_DENIED}
        except Exception as error:
            _log_delegated_collection_failure(error)
            return {"ok": False, "reason": module.COLLECTION_FAILED}
        finally:
            collection_lock.release()

    collection_lock = collection_locks[grant.profile] if collecting else None
    scope = module.Delegation(store_path, devices, collect_device if collecting else None)
    refusal = scope.refusal(name, arguments)
    if refusal is not None:
        return _auditor_refusal(refusal)
    with module.delegation_scope(scope), module.disclosure_scope(security_modes):
        server = module.delegated_mcp if collecting else module.mcp
        if collecting:
            try:
                output = await server.call_tool(name, arguments)
            except Exception as error:
                _log_delegated_collection_failure(error)
                return _auditor_refusal(module.COLLECTION_FAILED)
            payload = output.structured_content or {}
            if output.is_error or payload.get("ok") is not True:
                reason = payload.get("reason")
                if reason not in (module.COLLECTION_DENIED, module.COLLECTION_IN_PROGRESS):
                    reason = module.COLLECTION_FAILED
                return _auditor_refusal(reason)
        else:
            output = await server.call_tool(name, arguments)
        return await _auditor_result(output, scoped_directory, name)


async def _auditor_result(output, directory, name):
    from netops_auditor import disclosure
    structured = output.structured_content
    if (name in disclosure.NO_DEVICE_TEXT_TOOLS and disclosure.mode() == disclosure.STRICT
            and not output.is_error and isinstance(structured, dict)):
        annotated = {**structured, "strict_layer": "no-device-text"}
        for item in output.content:
            if item.type != "text":
                continue
            try:
                body = json.loads(item.text)
            except ValueError:
                continue
            if body == structured:
                item.text = json.dumps(annotated, separators=(",", ":"), ensure_ascii=False)
                break
        structured.update(annotated)
    return await _worker_result(output, directory)


async def _worker_result(output, directory):
    result = {"content": [item.model_dump(by_alias=True, exclude_none=True) for item in output.content],
              "structuredContent": output.structured_content, "isError": output.is_error, "_meta": output.meta or {}}
    return await _owned_thread(_redacted_result, result, _role_secrets(directory))


async def _overview_ipc(reader, bridge, server, arguments, sink, name="network_overview", waited=0.0):
    """Run a multi-target call; a closed gateway connection cancels it."""
    operation = asyncio.create_task(bridge.call(server, name, arguments, sink, waited))
    disconnect = asyncio.create_task(reader.read(1))
    try:
        await asyncio.wait((disconnect, operation), return_when=asyncio.FIRST_COMPLETED)
        if disconnect.done():
            return None
        return operation.result()
    finally:
        for task in (disconnect, operation):
            if not task.done():
                task.cancel()
        await asyncio.gather(disconnect, operation, return_exceptions=True)


async def run(role):
    from . import state_key  # noqa: F401  encrypted vault files open with the runtime state key of this role
    if os.geteuid() != UIDS[role] or os.getegid() != UIDS[role]:
        raise ValueError("Internal workers require their isolated role UID/GID")
    supplementary = set(os.getgroups())
    expected_supplementary = {TARGET_LOCK_GID} if role in TARGET_LOCK_ROLES else set()
    if supplementary != expected_supplementary:
        raise ValueError("Internal worker has an invalid shared target lock group")
    if role in TARGET_LOCK_ROLES:
        os.environ["NETOPS_TARGET_LOCK_DIR"] = str(TARGET_LOCK_DIR)
    else:
        os.environ.pop("NETOPS_TARGET_LOCK_DIR", None)
    directory = role_environment(role)
    os.environ["NETOPS_INVENTORY_PATH"] = str(directory / "inventory.json")
    os.environ["NETOPS_VAULT_PATH"] = str(directory / "vault.json")
    os.environ["NETOPS_ADMIN_CONFIG"] = str(directory / "config.json")
    os.environ["NETOPS_AUDITOR_STORE"] = str(directory / "store.sqlite")
    auditor = auditor_settings(directory, read_private) if role == "auditor" else AUDITOR_DEFAULTS
    os.environ["NETOPS_AUDITOR_TENANT"] = auditor["tenant"]
    os.environ["NETOPS_AUDITOR_CATALOG"] = auditor["catalog"]
    module = ROLE_SERVERS[role]()
    if role == "auditor":
        module.configure()
    elif role == "admin":
        if admin_devices(directory, read_private):
            module.configure(runtime_factory=lambda config: module.build_runtime(config, require_export=False),
                             result_filter=lambda payload: redact(payload, _role_secrets(directory))[0])
    bridge = HelperBridge() if role == "helper" else None
    lock = asyncio.Lock()
    collection_locks = defaultdict(threading.Lock)
    async def connection(reader, writer):
        try:
            if peer_uid(writer.get_extra_info("socket")) != UIDS["gateway"]:
                return
            raw = await asyncio.wait_for(reader.readline(), timeout=30)
            if not raw or len(raw) > MAX_MESSAGE:
                return
            message = json.loads(raw)
            if message.get("action") == "status":
                writer.write(b'{"ready":true}\n')
                await writer.drain()
                return
            # Auditor queries use independent SQLite connections while a
            # collection runs under its profile's lock.
            # Admin keeps the plain shared lock and Auditor none; only the Helper queue is bounded by the request limit.
            received = time.monotonic()
            async with (_slot(lock, reader, _queue_wait(message)) if role == "helper"
                        else nullcontext() if role == "auditor" else lock):
                waited = time.monotonic() - received if role == "helper" else 0.0
                if message.get("action") == "list":
                    tools = await bridge.tools(module.mcp) if bridge else [tool.to_mcp_tool().model_dump(by_alias=True, exclude_none=True) for tool in await module.mcp.list_tools()]
                    if role == "auditor":
                        for tool in await module.delegated_mcp.list_tools():
                            descriptor = tool.to_mcp_tool().model_dump(by_alias=True, exclude_none=True)
                            descriptor["inputSchema"]["additionalProperties"] = False
                            tools.append(descriptor)
                    response = {"tools": tools}
                elif message.get("action") == "call":
                    name, arguments = message.get("name"), message.get("arguments", {})
                    if not isinstance(name, str) or not isinstance(arguments, dict):
                        raise ValueError("Invalid tool request")
                    if bridge:
                        sink = None
                        if message.get("progress") is True and name in PROGRESS_TOOLS:
                            async def sink(done, total, text):
                                writer.write(progress_line(done, total, text))
                                await writer.drain()
                        # the disclosure input of this call (gateway security_modes); without it the default
                        # (strict) mode applies
                        from netops_helper import disclosure
                        with disclosure.use(disclosure.parse(message.get("security_modes"))):
                            if name in CANCELLABLE_TOOLS:
                                result = await _overview_ipc(reader, bridge, module.mcp, arguments, sink, name, waited)
                            else:
                                result = await bridge.call(module.mcp, name, arguments, sink, waited)
                        if result is None:
                            return
                    elif role == "auditor":
                        result = await _auditor_call(module, directory, name, arguments,
                                                     message.get("auditor_grant"), message.get("auditor_grant_key"),
                                                     collection_locks, security_modes=message.get("security_modes"))
                    else:
                        result = _admin_configuration_refusal(module) if role == "admin" else None
                        if result is None and role == "admin":
                            # the admin_gate input of this call (gateway.ADMIN_SECURITY_MODES); without it the
                            # default (strictest) mode applies
                            with module.security_modes(message.get("security_modes")):
                                output = await module.mcp.call_tool(name, arguments)
                            result = await _worker_result(output, directory)
                        elif result is None:
                            output = await module.mcp.call_tool(name, arguments)
                            result = await _worker_result(output, directory)
                    response = {"result": result}
                else:
                    raise ValueError("Unsupported role action")
                encoded = await _owned_thread(_encode_response, response)
            if len(encoded) > MAX_MESSAGE:
                raise ValueError("Role response exceeds supported message size")
            writer.write(encoded)
            await writer.drain()
        except _Dropped as dropped:
            # Never run later: the request was refused unexecuted (no capacity in time) or its caller is gone.
            if dropped.refused:
                try:
                    name = message.get("name")
                    if message.get("action") == "call" and isinstance(name, str) and name in CAPTURE_TOOLS:
                        response = {"result": {"isError": True, "content": [{"type": "text", "text": ROLE_BUSY}],
                                               "_meta": refusal_meta(name, "role_busy")}}
                    else:
                        response = {"error": ROLE_BUSY}
                    writer.write(_encode_response(response))
                    await writer.drain()
                except (OSError, ConnectionError):
                    pass
        except (Exception, asyncio.CancelledError) as error:
            print("Role operation failed: " + type(error).__name__, file=sys.stderr, flush=True)
            try:
                writer.write(b'{"error":"Role operation failed; no automatic retry"}\n')
                await writer.drain()
            except (OSError, ConnectionError):
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                # The RPC caller can cancel while the worker is still collecting.
                pass
    socket_path = RUNTIME / role / "worker.sock"
    server = await asyncio.start_unix_server(connection, str(socket_path), limit=MAX_MESSAGE + 1)
    os.chmod(socket_path, 0o666)
    async with server:
        await server.serve_forever()
