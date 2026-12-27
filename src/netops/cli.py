import argparse
import asyncio
from heapq import merge
from itertools import chain
import json
import os
import sys
from netops_core.history_kinds import DEFAULT_ALIAS, DEFAULT_KINDS
from . import __version__
from .files import STATE, UIDS, read_private
from .state import StateCompatibilityError, OperatorAccessError, read_state_settings, require_initialized
from .diagnostics import (RoleConfigurationError, SyslogConfigurationError, operation_message, startup_message,
                          OPERATION_FAILURE, OPERATION_PERMISSION, OPERATION_SUFFIX,
                          GENERAL_OPERATION_FAILURE, GENERAL_OPERATION_PERMISSION)

async def selftest():
    from .worker import ROLE_SERVERS

    roles = {}
    failed = False
    for role, load in ROLE_SERVERS.items():
        module = load()
        names = [tool.name for tool in await module.mcp.list_tools()]
        if role == "helper":
            from netops_helper.proxy import Proxy, TOOL_ARGUMENT_SCHEMAS
            names.append(Proxy._target_scope_tool()["name"])
            expected = TOOL_ARGUMENT_SCHEMAS
        elif role == "admin":
            expected = module.published_tool_names()
        else:
            expected = module.TOOL_NAMES
        if missing := set(expected).difference(names):
            print(f"selftest: {role} missing tools: {', '.join(sorted(missing))}", file=sys.stderr)
            failed = True
        roles[role] = {"tools": len(names), "names": names}
    print(json.dumps({"version": __version__, "roles": roles}, sort_keys=True))
    return 1 if failed else 0

def admin_outcome(payload):
    result = payload.get("result") if isinstance(payload, dict) else None
    structured = result.get("structuredContent") if isinstance(result, dict) else None
    if isinstance(structured, dict):
        value = structured.get("result")
        if isinstance(value, dict):
            value = value.get("result")
        return value if isinstance(value, str) else None
    return None

def valid_audit_record(item):
    # Empty HTTP bodies can produce a null payload. Only the envelope is common to all events.
    return (isinstance(item, dict) and "payload" in item
            and all(isinstance(item.get(key), str) and item[key].strip()
                    for key in ("time", "direction", "correlation")))

def note_pending(chains, item):
    chain = chains.setdefault(item["correlation"], {"request": None, "interrupted": None, "admin": None, "response": False, "withheld": False, "left": False})
    direction = item["direction"]
    payload = item.get("payload")
    if direction == "request":
        payload = payload if isinstance(payload, dict) else {}
        params = payload.get("params")
        params = params if isinstance(params, dict) else {}
        chain["request"] = {"time": item["time"], "correlation": item["correlation"], "method": payload.get("method"), "request_id": payload.get("id"), "tool": params.get("name")}
    elif direction == "client_disconnect":
        if isinstance(payload, dict) and payload.get("phase") == "before_dispatch" and payload.get("complete_body") is True and payload.get("operation_executed") is False:
            chain["left"] = True
    elif direction == "interrupted":
        may = not (isinstance(payload, dict) and payload.get("operation_may_have_completed") is False)
        chain["interrupted"] = chain["interrupted"] is True or may
    elif direction == "response_withheld":
        chain["withheld"] = True
    elif direction == "response":
        outcome = admin_outcome(payload)
        if outcome in ("unknown", "revert-failed"):
            chain["admin"] = chain["admin"] or outcome
        else:
            chain["response"] = True

def pending_entries(chains):
    for chain in chains.values():
        if chain["request"] is None:
            continue
        if chain["admin"]:
            outcome = "Admin result " + chain["admin"] + "; inspect admin_status and the actual device; never retry automatically"
        elif chain["interrupted"] is False:
            outcome = "interrupted before dispatch; the operation was not executed"
        elif chain["interrupted"] and chain["response"]:
            outcome = "interrupted; a response is recorded; the client may not have received it; inspect audit export, status and the actual device before any repeat; do not retry writes automatically"
        elif chain["interrupted"]:
            outcome = "interrupted before a result was recorded; the operation may have completed; inspect the device before any repeat"
        elif chain["withheld"]:
            outcome = "response withheld because the token changed; the operation may have completed; inspect status and the device"
        elif chain["response"]:
            continue
        elif chain["left"]:
            outcome = "client left before dispatch; the operation was not executed"
        else:
            outcome = "no response recorded; the operation may have completed; do not retry writes automatically"
        yield {**chain["request"], "outcome": outcome}

DEFAULT_TAIL_LINES = 100
MAX_TAIL_LINES = 10000
KIND_GUIDANCE = (
    "Omit --kinds to request the default subset (" + ", ".join(DEFAULT_KINDS) + "). "
    f"To add IPv4 routes, use --kinds {DEFAULT_ALIAS},route4. "
    "Collection depends on device support and permissions."
)

def _kind_list(value):
    """--kinds: trimmed names; an empty value or an empty item is refused instead of widening or shortening the scope."""
    items = [item.strip() for item in value.split(",")]
    if not all(items):
        raise argparse.ArgumentTypeError("empty kind in the list. " + KIND_GUIDANCE)
    return items

def _tail_lines(value):
    try:
        lines = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a whole number from 1 to %d" % MAX_TAIL_LINES) from None
    if not 1 <= lines <= MAX_TAIL_LINES:
        raise argparse.ArgumentTypeError("expected a whole number from 1 to %d" % MAX_TAIL_LINES)
    return lines

def main(*, container=False):
    parser = argparse.ArgumentParser(prog="netops")
    commands = parser.add_subparsers(dest="command", required=True, metavar="{version,selftest,serve,connection,health,init,export,import,configure,admin,auditor,ca,token,audit,mode,check-intent,capture}")
    for name in ("version", "selftest", "serve", "connection"):
        commands.add_parser(name)
    health = commands.add_parser("health", allow_abbrev=False)
    health.add_argument("--probe", action="store_true", help="exit with status 1 instead of 2 on failure for Docker")
    worker = commands.add_parser("worker")
    worker.add_argument("role", choices=("helper", "auditor", "admin"))
    init = commands.add_parser("init")
    init.add_argument("--audit", choices=("local", "syslog"))
    init.add_argument("--accept-local-audit", action="store_true")
    init.add_argument("--syslog-host")
    init.add_argument("--syslog-port", type=int, default=6514)
    init.add_argument("--audit-budget", type=int, default=268435456)
    init.add_argument("--disable-admin", action="store_true")
    export = commands.add_parser("export", help="export the settings of a stopped instance",
                                 description="Redirect binary stdout to a file. The summary and SHA-256 go to stderr. "
                                             "Keep the source state.key separate from this file.")
    export.add_argument("--check", action="store_true",
                        help="report readiness and how many changes will lose undo, without writing an export")
    transfer = commands.add_parser("import", help="import settings into a new, empty state volume",
                                   description="Read an encrypted export from stdin and print a summary to stdout. "
                                               "Do not run init first.")
    transfer.add_argument("--source-key", required=True, metavar="PATH",
                          help="path to the source instance's state.key outside the state volume")
    transfer.add_argument("--check", action="store_true", help="check the export without writing state or a key")
    configure = commands.add_parser("configure")
    configure.add_argument("role", choices=("helper", "admin", "auditor", "auditor-delegation", "syslog"))
    for role in ("admin", "auditor"):
        tool = commands.add_parser(role, add_help=False)
        tool.add_argument("--help", action="store_true", dest="role_help")
        tool.add_argument("--version", action="store_true", dest="role_version")
        tool.add_argument("arguments", nargs=argparse.REMAINDER)
    ca = commands.add_parser("ca")
    ca.add_argument("action", choices=("export", "rotate"), default="export", nargs="?")
    token = commands.add_parser("token")
    token.add_argument("action", choices=("show", "rotate", "revoke"))
    token.add_argument("--scope", choices=("owner", "read"), default="owner",
                       help="owner token (default) or the optional read token for Helper and Auditor reads")
    audit = commands.add_parser("audit", help="read the local audit log",
                                description="show and export print every audit record; tail prints the last --lines records.")
    audit.add_argument("action", choices=("show", "tail", "export", "pending", "stats", "recover", "reassemble"), default="show", nargs="?")
    audit.add_argument("--lines", type=_tail_lines, metavar="N",
                       help="audit tail only: number of last records, 1-%d (default %d)" % (MAX_TAIL_LINES, DEFAULT_TAIL_LINES))
    audit.add_argument("--record-id")
    from .modes import add_parser as add_mode_parser, check_arguments as check_mode_arguments
    add_mode_parser(commands)
    intent = commands.add_parser("check-intent", help="run one read-only inventory intent check")
    intent.add_argument("plan", help="plan name in each device's helper.intent inventory")
    intent.add_argument("--inventory", required=True, help="path to the NetOps inventory JSON")
    intent.add_argument("--endpoint", required=True, help="HTTPS NetOps MCP endpoint ending in /mcp")
    intent.add_argument("--ca", required=True, help="path to the NetOps instance CA certificate")
    intent.add_argument("--token-file", required=True, help="path to the MCP access token file")
    intent.add_argument("--notify", action="store_true", help="send mismatches using NETOPS_DISCORD_WEBHOOK")
    capture = commands.add_parser("capture", help="store Helper state snapshots or configuration backups")
    capture.add_argument("--endpoint", required=True, help="HTTPS NetOps MCP endpoint ending in /mcp")
    capture.add_argument("--ca", required=True, help="path to the NetOps instance CA certificate")
    capture.add_argument("--token-file", required=True, help="path to the MCP access token file")
    capture.add_argument("--kind", required=True, choices=("state", "config"), help="state snapshots or configuration backups")
    capture.add_argument("--target", action="append", help="enrolled target alias (repeatable)")
    capture.add_argument("--inventory-group", action="append", help="Helper inventory group (repeatable)")
    capture.add_argument("--kinds", type=_kind_list,
                         help="Comma-separated snapshot kinds for --kind state only. " + KIND_GUIDANCE)
    capture.add_argument("--lock-file", help="lock that keeps two runs of the same kind from overlapping "
                                             "(default: $XDG_RUNTIME_DIR or the temporary directory)")
    try:
        args = parser.parse_args()
    except SystemExit as error:
        # argparse has already printed its diagnostic. Docker reserves status 2.
        if error.code == 2 and sys.argv[1:2] == ["health"] and any(
                arg.partition("=")[0] == "--probe" for arg in sys.argv[2:]):
            return 1
        raise
    if args.command == "token" and args.action == "revoke" and args.scope != "read":
        parser.error("token revoke applies to --scope read only")
    if args.command == "capture" and args.kind == "config" and args.kinds is not None:
        parser.error("--kinds applies to --kind state only")
    if args.command == "mode":
        check_mode_arguments(parser, args)
    if args.command == "audit":
        if args.action == "reassemble" and args.record_id is None:
            parser.error("audit reassemble requires --record-id")
        if args.action != "reassemble" and args.record_id is not None:
            parser.error("--record-id is only valid for audit reassemble")
        if args.action != "tail" and args.lines is not None:
            parser.error("--lines is only valid for audit tail; show and export print every record")
        if args.lines is None:
            args.lines = DEFAULT_TAIL_LINES
    try:
        if container and (
            args.command in {"connection", "check-intent", "capture"}
            or (args.command == "ca" and args.action == "export")
            or (args.command == "audit" and args.action != "recover")
        ):
            from .bootstrap import adopt_capture_lock, demote_gateway
            if args.command == "capture":
                adopt_capture_lock(args.lock_file)
            demote_gateway()
        if args.command == "check-intent":
            from .intent import main as check_intent
            return check_intent(args)
        if args.command == "capture":
            from .capture import main as capture_main
            return capture_main(args)
        if args.command == "mode":
            from .modes import main as mode_main
            return mode_main(args, container=container)
        if args.command == "version":
            print(__version__)
            return 0
        if args.command == "selftest":
            return asyncio.run(selftest())
        if args.command == "worker":
            from .worker import run
            return asyncio.run(run(args.role))
        if args.command == "health":
            from .health import check
            return check()
        if args.command == "serve":
            from .bootstrap import serve
            serve()
            return 0
        if args.command == "init":
            from .init import initialize
            return initialize(args)
        if args.command == "export":
            from . import export
            return export.main(args)
        if args.command == "import":
            from . import import_state
            return import_state.main(args)
        if args.command == "configure":
            from .operator import configure
            return configure(args.role)
        if args.command in ("admin", "auditor"):
            if args.role_version:
                print("NetOps " + __version__ + " (" + args.command + ")")
                return 0
            from .operator import role_cli
            arguments = ["--help"] if args.role_help else args.arguments
            return role_cli(args.command, arguments)
        if args.command == "ca":
            if args.action == "rotate":
                from .operator import rotate_instance_ca
                return rotate_instance_ca()
            require_initialized(STATE)
            sys.stdout.write(read_private(STATE / "gateway" / "ca.pem", owner=UIDS["gateway"]).decode())
            return 0
        if args.command == "connection":
            require_initialized(STATE)
            from .init import connection
            connection(json.loads(read_private(STATE / "gateway" / "config.json", owner=UIDS["gateway"])))
            return 0
        if args.command == "token":
            if os.geteuid() != 0:
                raise OperatorAccessError("Use the image default container user for token display or rotation; remove any --user override")
            require_initialized(STATE)
            read_state_settings(STATE)
            if container:
                from .bootstrap import demote_gateway
                if args.action in {"show", "rotate"}:
                    from .state_key import provide
                    provide(UIDS["gateway"])
                demote_gateway()
            from . import access_tokens
            if args.scope == "read":
                if args.action == "show":
                    sys.stdout.write(access_tokens.show_read(STATE))
                    return 0
                if args.action == "rotate":
                    access_tokens.rotate_read(STATE)
                    print("Read token rotated; the previous read token is invalid.")
                elif access_tokens.revoke_read(STATE):
                    print("Read token revoked; it is no longer accepted.")
                else:
                    print("No read token was configured.")
                return 0
            if args.action == "show":
                sys.stdout.write(access_tokens.show_owner(STATE))
            else:
                access_tokens.rotate_owner(STATE)
                print("Token rotated; existing authorization is invalid.")
            return 0
        if args.command == "audit" and args.action == "reassemble":
            from .syslog_parts import ID, MAX_MESSAGE_BYTES, ReassemblyError, decode_messages
            if ID.fullmatch(args.record_id) is None:
                sys.stderr.write("netops: reassembly_argument_error line_0\n")
                return 2
            consumed = 0
            read_failed = False
            warned = False
            def messages():
                nonlocal consumed, read_failed
                try:
                    limit = MAX_MESSAGE_BYTES + 2
                    while line := sys.stdin.buffer.readline(limit):
                        consumed += 1
                        if len(line) == limit and not line.endswith(b"\n"):
                            while (rest := sys.stdin.buffer.readline(limit)) and not rest.endswith(b"\n"):
                                pass
                            yield b""
                        else:
                            yield line.removesuffix(b"\n")
                except Exception:
                    read_failed = True
                    raise
            def warning(item):
                nonlocal warned
                warned = True
                sys.stderr.write(json.dumps({"schema": "netops-syslog-reassembly-warning/1",
                                             "code": item.code, "line_number": item.line_number},
                                            separators=(",", ":"), ensure_ascii=True) + "\n")
            try:
                original = decode_messages(messages(), args.record_id, on_warning=warning)
            except Exception as error:
                if read_failed:
                    sys.stderr.write("netops: reassembly_read_error after_line_" + str(consumed) + "\n")
                elif isinstance(error, ReassemblyError):
                    location = "after_line_" if error.end else "line_"
                    sys.stderr.write("netops: reassembly_validation_error " + location + str(error.line_number) + "\n")
                else:
                    raise
                return 2
            sys.stdout.buffer.write(original)
            sys.stdout.buffer.flush()
            return 3 if warned else 0
        if args.command == "audit" and args.action == "recover":
            from .operator import recover_audit
            return recover_audit()
        if args.command == "audit":
            require_initialized(STATE)
            from .audit import READ_SEGMENT, RECOVER_HINT, eviction_snapshot, file_order, split_records
            from .redaction import terminal_safe
            from collections import Counter, deque
            entries = deque(maxlen=args.lines)
            chains = {}
            counts = Counter()
            total_bytes = 0
            total_records = 0
            directory = STATE / "gateway" / "audit"
            problems = []
            def records(paths):
                for path in paths:
                    try:
                        raw = read_private(path, 33554432, UIDS["gateway"])
                    except FileNotFoundError:
                        # The writer may rotate, evict or deliver a file after our listing.
                        continue
                    lines, fragment = split_records(raw)
                    if fragment:
                        problems.append(path.name + " ends with an incomplete record that was not shown; " + RECOVER_HINT)
                    for line in lines:
                        try:
                            item = json.loads(line)
                        except ValueError:
                            problems.append(path.name + " holds a complete record that is not valid JSON and was not shown; keep the segment and inspect it, `audit recover` does not change complete records")
                            continue
                        if not valid_audit_record(item):
                            problems.append(path.name + " contains an invalid audit record. Results are incomplete because this record was skipped. Keep the file for inspection. `audit recover` does not change complete records")
                            continue
                        yield item, len(line) + 1

            def eviction_records(history):
                for item in history:
                    if not valid_audit_record(item):
                        problems.append("Eviction history contains an invalid audit record. Results are incomplete because this record was skipped.")
                        continue
                    yield item, 0

            evicted, history = eviction_snapshot(directory, UIDS["gateway"])
            segments = sorted(directory.glob("*.jsonl"), key=file_order)
            local = merge(records(path for path in segments if not READ_SEGMENT.fullmatch(path.name)),
                          records(path for path in segments if READ_SEGMENT.fullmatch(path.name)),
                          eviction_records(history), key=lambda row: row[0]["time"])
            queue = records(sorted(directory.glob("*.queue"), key=file_order))
            for item, size in chain(local, queue):
                if args.action == "tail":
                    entries.append(item)
                elif args.action == "pending" and size:
                    note_pending(chains, item)
                elif args.action in ("show", "export"):
                    print(terminal_safe(item))
                elif args.action == "stats" and size:
                    total_bytes += size
                    total_records += 1
                    counts[item["direction"]] += 1
            if args.action == "tail":
                for item in entries:
                    print(terminal_safe(item))
            elif args.action == "pending":
                for item in pending_entries(chains):
                    print(terminal_safe(item))
            elif args.action == "stats":
                rejections_path = STATE / "gateway" / "audit" / "rejections.json"
                rejections = json.loads(read_private(rejections_path, 4096, UIDS["gateway"])) if rejections_path.exists() else None
                print(terminal_safe({"records": total_records, "bytes": total_bytes, "mean_record_bytes": total_bytes / total_records if total_records else 0, "directions": dict(counts), "unauthenticated_rejections": rejections, "evicted_segments": evicted}))
            for problem in problems:
                sys.stderr.write("netops: audit " + problem + "\n")
            return 1 if problems else 0
    except KeyboardInterrupt:
        if args.command != "auditor":
            raise
        sys.stderr.write("netops: interrupted by the user\n")
        return 130
    except Exception as error:
        detail = operation_message(error)
        if detail is None:
            if isinstance(error, (StateCompatibilityError, OperatorAccessError)):
                detail = str(error)
            elif isinstance(error, PermissionError):
                detail = OPERATION_PERMISSION if args.command == "configure" else GENERAL_OPERATION_PERMISSION
            elif isinstance(error, OSError):
                detail = OPERATION_FAILURE if args.command == "configure" else GENERAL_OPERATION_FAILURE
            elif args.command == "configure":
                trusted = SyslogConfigurationError if args.role == "syslog" else RoleConfigurationError
                detail = str(error) if isinstance(error, trusted) else OPERATION_FAILURE
            elif args.command == "serve":
                detail = startup_message(error)
            else:
                detail = str(error) if args.command in ("init", "connection", "ca", "audit", "health", "mode") and isinstance(error, ValueError) else type(error).__name__
        sys.stderr.write("netops: " + detail + OPERATION_SUFFIX)
        return 1 if args.command == "health" and args.probe else 2

if __name__ == "__main__":
    raise SystemExit(main())
