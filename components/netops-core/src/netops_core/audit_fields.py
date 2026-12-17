"""Audit fields of a device call and the audit wrapper of a device operation (audit events).

Faithful transfer of ``_audit_fields``, ``_label_preserving_ssh_read``, ``_missing_continuation`` and
``_audit_device_call`` of the Helper engine. Only the standard library is imported. What belongs to a role or to a
vendor (the catalogue of read queries, the probe of a family and its recipes, the page cache, the audit record) is passed
in through ``AuditRules`` and ``AuditHooks``; this module adds no rule and no data of its own.
"""

from __future__ import annotations

import inspect
import ipaddress
import secrets
from collections.abc import Callable, Container
from dataclasses import dataclass
from datetime import datetime
from functools import wraps
from typing import Any

from .pages import named_snapshot, validate_pagination

INVALID_AUDIT_VALUE = "<invalid>"


@dataclass(frozen=True)
class AuditRules:
    """Role and vendor knowledge for ``audit_fields``.

    ``normalize_platform`` raises ``ValueError`` for an unknown platform; ``query_known(platform, query)`` tells whether
    the query exists in the read catalogue; ``recipe_known(value, ssh_platform)`` whether it is a diagnostic recipe of
    that target; ``probe_target(address)`` is the probe parser of the family (``ValueError`` on refusal; ``6`` or
    ``"name"`` are the kinds that are recorded); ``probe_recorded(ssh_platform, recipe)`` tells whether the destination
    of that recipe is probed on that target at all (the role or the plugin decides; by default it never is);
    ``wireless_paths``, ``wireless_log`` and ``log_mac`` are the REST paths of the
    Wi-Fi reads; ``transport_error_codes`` and ``digest_text`` come from the role's sanitizer.
    """

    normalize_platform: Callable[[Any], str]
    query_known: Callable[[str, str], bool]
    recipe_known: Callable[[str, str | None], bool]
    probe_target: Callable[[str], Any]
    wireless_paths: Container[str]
    wireless_log: str
    log_mac: Callable[[str], Any]
    transport_error_codes: Container[str]
    digest_text: Callable[[str], str]
    probe_recorded: Callable[[str | None, Any], bool] = lambda ssh_platform, recipe: False


def audit_fields(arguments: dict[str, Any], result: dict[str, Any], rules: AuditRules,
                 ssh_platform: str | None = None,
                 diagnostic_names: tuple[str, ...] = ()) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    endpoint = arguments.get("endpoint")
    if isinstance(endpoint, str):
        if endpoint in rules.wireless_paths:
            fields.update(channel="https", request="GET " + endpoint)
        elif rules.log_mac(endpoint) is not None:
            fields.update(channel="https", request="GET " + rules.wireless_log)
    for name in ("port", "count", "offset", "max_bytes", "timeout"):
        value = arguments.get(name)
        if isinstance(value, int) and not isinstance(value, bool):
            fields[name] = value
    for name in ("use_tls", "acknowledge_unencrypted"):
        value = arguments.get(name)
        if isinstance(value, bool):
            fields[name if name != "acknowledge_unencrypted" else "plaintext_acknowledged"] = value
    if isinstance(arguments.get("oids"), list):
        fields["item_count"] = len(arguments["oids"])
    platform: str | None = None
    if "platform" in arguments:
        try:
            platform = rules.normalize_platform(arguments["platform"])
        except ValueError:
            fields["platform"] = INVALID_AUDIT_VALUE
        else:
            fields["platform"] = platform
    if "query" in arguments:
        query = arguments["query"]
        valid = (platform is not None and isinstance(query, str)
                 and rules.query_known(platform, query))
        fields["query"] = query if valid else INVALID_AUDIT_VALUE
    if "recipe" in arguments:
        value = arguments["recipe"]
        valid = isinstance(value, str) and rules.recipe_known(value, ssh_platform)
        fields["recipe"] = value if valid else INVALID_AUDIT_VALUE
    destination = arguments.get("address")
    if (rules.probe_recorded(ssh_platform, fields.get("recipe"))
            and isinstance(destination, str) and "%" not in destination):
        try:
            kind = rules.probe_target(destination)
        except ValueError:
            pass
        else:
            if kind == 6 or (kind == "name" and destination in diagnostic_names):
                fields["destination_address"] = destination
    for name in ("address", "source_address"):
        value = arguments.get(name)
        if isinstance(value, str):
            try:
                parsed = ipaddress.IPv4Network(value) if "/" in value else ipaddress.IPv4Address(value)
            except ValueError:
                continue
            ends = (parsed.network_address, parsed.broadcast_address) if "/" in value else (parsed,)
            if str(parsed) == value and not any(
                    end.is_multicast or end.is_unspecified or int(end) == 4294967295 for end in ends):
                fields["destination_address" if name == "address" else "source_address"] = value
    for name in ("source_port", "destination_port"):
        value = arguments.get(name)
        if type(value) is int and 0 <= value <= 65535:
            fields[name] = value
    value = arguments.get("protocol")
    if type(value) is int and value in (6,17):
        fields["protocol"] = value
    for name in ("src", "dst"):
        value = arguments.get(name)
        if isinstance(value, str):
            try:
                parsed = ipaddress.IPv4Address(value)
            except ValueError:
                continue
            if str(parsed) == value:
                fields["source_address" if name == "src" else "destination_address"] = value
    if arguments.get("proto") in ("tcp", "udp", "icmp"):
        fields["protocol"] = {"tcp": 6, "udp": 17, "icmp": 1}[arguments["proto"]]
    for name in ("since", "until"):
        if name in arguments:
            value = arguments[name]
            try:
                parsed = datetime.strptime(value, "%Y-%m-%d %H:%M:%S") if isinstance(value, str) else None
            except ValueError:
                parsed = None
            fields[name] = (value if parsed is not None and
                            parsed.strftime("%Y-%m-%d %H:%M:%S") == value else INVALID_AUDIT_VALUE)
    if isinstance(result.get("error_code"), str) and result["error_code"] in rules.transport_error_codes:
        fields["detail"] = result["error_code"]
    if result.get("deadline_reached") is True:
        fields["detail"] = "deadline_reached"
    path = arguments.get("remote_path",arguments.get("path"))
    if isinstance(path, str):
        fields["path_sha256"] = rules.digest_text(path)
    for name in (
        "query", "platform", "total_bytes", "returned_bytes", "pagination_source",
        "transport", "rc", "virtual_server",
    ):
        value = result.get(name)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            fields[name] = value
    for name in ("content_sha256",):
        value = result.get(name)
        if isinstance(value, str):
            fields["result_sha256"] = value
            break
    return fields


def label_preserving_ssh_read(platform: object, query: object, *,
                              normalize_platform: Callable[[Any], str],
                              uses_scoped_ssh_redaction: Callable[[str, Any], bool]) -> bool:
    """Whether an `ssh_read` is a version 2 Ruckus read whose text keeps its labels.

    These are Unleashed `config_settings` and ZoneFlex `wlans` and `snmp`. The read, its cache key and the audit's
    continuation check all use this one definition, so an accepted spelling of the platform counts as
    its normalized name everywhere.
    """
    try:
        normalized = normalize_platform(platform)
    except ValueError:
        return False
    return uses_scoped_ssh_redaction(normalized, query)


@dataclass(frozen=True)
class ContinuationRules:
    """The page cache of the role for ``missing_continuation``.

    ``continuations`` maps an event to ``(key_of(auth, arguments), expired_message, unnamed_message)``;
    ``load(key, auth, device_log=..., known_secrets_only=...)`` returns the stored result or ``None``;
    ``is_log_query`` and ``label_preserving`` are the role's rules for a device log and for a label-keeping read.
    """

    continuations: dict[str, tuple[Callable[..., Any], str, str]]
    load: Callable[..., Any]
    normalize_platform: Callable[[Any], str]
    is_log_query: Callable[[str, Any], bool]
    label_preserving: Callable[[object, object], bool]


def missing_continuation(
    event: str, auth: Any, arguments: dict[str, Any], rules: ContinuationRules,
) -> str | None:
    continuation = rules.continuations.get(event)
    offset = arguments.get("offset")
    if continuation is None or type(offset) is not int or offset <= 0:
        return None
    key_of, message, unnamed = continuation
    snapshot = arguments.get("content_sha256")
    if not named_snapshot(snapshot):
        return unnamed
    try:
        validate_pagination(offset, arguments.get("max_bytes"))
        key = (*key_of(auth, arguments), snapshot)
    except Exception:
        return None
    scoped = rules.label_preserving(arguments.get("platform"), arguments.get("query"))
    # The read rechecks a device log page with the log rule (`device_log`); the audit's check uses the same rule.
    try:
        device_log = event == "ssh_read" and rules.is_log_query(rules.normalize_platform(arguments.get("platform")),
                                                                arguments.get("query"))
    except ValueError:
        device_log = False
    return message if rules.load(key, auth, device_log=device_log,
                                 known_secrets_only=scoped) is None else None


@dataclass(frozen=True)
class AuditHooks:
    """What ``audit_device_call`` takes from the role.

    ``record(event, **fields)`` writes the audit record; ``fields_of(arguments, result, auth)`` is ``audit_fields`` with the
    role's rules; ``device_name(event, auth)`` is the (redacted) device label; ``missing(event, auth, arguments)`` is
    ``missing_continuation``; ``refuse(message)`` builds the pagination refusal; ``cause(exc)`` is the transport cause;
    ``operation(auth)`` is the context manager around a synchronous call; ``after(event, arguments, result)`` runs
    after a successful synchronous call; ``preflight_error`` and ``post_error`` are the two audit exceptions.
    """

    record: Callable[..., Any]
    fields_of: Callable[[dict[str, Any], dict[str, Any], Any], dict[str, Any]]
    device_name: Callable[[str, Any], Any]
    missing: Callable[[str, Any, dict[str, Any]], str | None]
    refuse: Callable[[str], Exception]
    cause: Callable[[Exception], str | None]
    operation: Callable[[Any], Any]
    after: Callable[[str, dict[str, Any], dict[str, Any]], Any]
    preflight_error: type[Exception]
    post_error: type[Exception]


def audit_device_call(function: Any, hooks: AuditHooks) -> Any:
    signature = inspect.signature(function)
    event = function.__name__

    def preflight(auth: Any, arguments: dict[str, Any]) -> str:
        try:
            operation_id = f"op_{secrets.token_hex(16)}"
            fields = hooks.fields_of(arguments, {}, auth)
            if auth.legacy_ssh is not None:
                fields["legacy_ssh"] = auth.legacy_ssh
            hooks.record(
                event, operation_id=operation_id, device=hooks.device_name(event, auth), status="started",
                **fields,
            )
        except Exception as exc:
            raise hooks.preflight_error(
                "mandatory audit preflight failed; device operation was not started"
            ) from exc
        return operation_id

    def complete(
        auth: Any,
        arguments: dict[str, Any],
        status: str,
        operation_id: str,
        result: dict[str, Any] | None = None,
        detail: str | None = None,
    ) -> None:
        fields = hooks.fields_of(arguments, result or {}, auth)
        if auth.legacy_ssh is not None:
            fields["legacy_ssh"] = auth.legacy_ssh
        if detail is not None:
            fields["detail"] = detail
        try:
            hooks.record(
                event, operation_id=operation_id, device=hooks.device_name(event, auth), status=status, **fields,
            )
        except Exception as exc:
            raise hooks.post_error(
                "mandatory audit completion failed after the operation started"
            ) from exc

    if inspect.iscoroutinefunction(function):
        @wraps(function)
        async def async_wrapper(auth: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
            bound = signature.bind(auth, *args, **kwargs)
            arguments = dict(bound.arguments)
            missing = hooks.missing(event, auth, arguments)
            if missing is not None:
                raise hooks.refuse(missing)
            operation_id = preflight(auth, arguments)
            try:
                result = await function(auth, *args, **kwargs)
            except Exception as exc:
                complete(
                    auth, arguments, "failed", operation_id,
                    detail=hooks.cause(exc) or type(exc).__name__,
                )
                raise
            complete(
                auth, arguments, "ok" if result.get("ok") is True else "failed",
                operation_id, result,
            )
            return result
        return async_wrapper

    @wraps(function)
    def wrapper(auth: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
        bound = signature.bind(auth, *args, **kwargs)
        arguments = dict(bound.arguments)
        missing = hooks.missing(event, auth, arguments)
        if missing is not None:
            raise hooks.refuse(missing)
        operation_id = preflight(auth, arguments)
        try:
            with hooks.operation(auth):
                result = function(auth, *args, **kwargs)
            hooks.after(event, arguments, result)
        except Exception as exc:
            complete(
                auth, arguments, "failed", operation_id,
                detail=hooks.cause(exc) or type(exc).__name__,
            )
            raise
        complete(
            auth, arguments, "ok" if result.get("ok") is True else "failed",
            operation_id, result,
        )
        return result
    return wrapper
