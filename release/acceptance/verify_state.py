#!/usr/bin/env python3
import argparse
import difflib
import hashlib
import http.client
import importlib.util
import json
import os
import re
import ssl
import sys
import tarfile
from pathlib import Path

PROTOCOL = "2025-06-18"
UNCHANGED = ("gateway/ca.pem", "gateway/ca.key", "gateway/server.key", "gateway/token")
# NetOps 1.0.22 encrypts private state files at rest. Its first start after an upgrade from 1.0.21 replaces
# the plain CA keys, token files and role vaults by encrypted files with the same owner and mode and adds the key
# identifier record; the CA certificate and the server key stay byte-identical. Later upgrades find them encrypted
# and keep every file of UNCHANGED byte-identical again.
SEALING_RELEASE = (1, 0, 22)
SEALING_UNCHANGED = ("gateway/ca.pem", "gateway/server.key")
SEALING_CHANGED = ("gateway/ca.key", "gateway/token")
SEALED_MAGIC = b"NETOPS-SEALED\x00\x01"
SEALED = "NETOPS-SEALED"
TOKEN_RECORD = "netops-token/2"
TOKEN_PREFIX = b'{"format":"netops-token/2"'
TOKEN_FILES = ("gateway/token", "gateway/token-read")
STATE_KEY_RECORD = "gateway/state-key.json"
GATEWAY_UID = 51000
HEADERS = "to-headers.json"
SEALED_FILE = re.compile(r"gateway/(?:retired-ca-[^/]+/)?ca\.key|gateway/token(?:-read)?"
                         r"|(?:helper|admin|auditor)/vault\.json|auditor/delegated/[^/.][^/]*/vault\.json")
MAY_CHANGE = {"gateway/instance.lock", "gateway/server.pem", "gateway/config.json",
              "gateway/audit/rejections.json", "helper/operations.jsonl", "admin/operations.jsonl"}
# Values that differ between two captures of the same API are masked only at these approved paths and only when they
# have the approved JSON type (a list item is "*"); anywhere else, or with another shape, they are compared as they are.
_ELAPSED = ("number",)
_MOMENT = ("string", "number")
DYNAMIC_PATHS = {
    **{(name,): _MOMENT for name in ("time", "timestamp", "now", "started", "started_at", "checked_at", "generated_at")},
    **{(name,): _ELAPSED for name in ("uptime", "uptime_seconds", "days_remaining", "expires_in_days", "age_hours")},
    ("devices", "*", "age_hours"): ("number", "null"),
}
PRODUCT_PATH = ("version",)
API_KINDS = ("added", "definition", "response")
KEY_FIELDS = ("added_keys", "removed_keys", "changed_keys")
VALUE_FIELDS = ("added_keys", "changed_keys")
SHORT_SCALAR = 64
CATALOG = "read_query_catalog"
CATALOG_PAGE_LIMIT = 100
CATALOG_MAX_PAGES = 64
COMPARED = (("helper_status", "helper_status"), ("target_scope", "target_scope"),
            ("read_query_catalog", "read_query_catalog"), ("ssh_read_not_enrolled", "ssh_read"),
            ("audit_status", "audit_status"), ("admin_status", "admin_status"))
MCP_FILES = ("from-mcp.json", "to-mcp.json", "rollback-mcp.json")
# Prompts and the server capabilities are part of the compared API next to the tools: a prompt is the API
# object "prompt:<name>", the capabilities of the initialize result are the object "mcp:capabilities".
PROMPT_PREFIX = "prompt:"
CAPABILITIES = "mcp:capabilities"
PLACEHOLDER_REASON = re.compile(r"\bTODO\(")
# The refusal of ssh_read for an alias that is not enrolled (proxy.py: public_message); both captures must carry it.
NOT_ENROLLED_REFUSAL = "The target alias is not present in the credential vault."
# tools/list and prompts/list continue with nextCursor; the captured continuation pages are kept in
# calls["tools/list_pages"] and calls["prompts/list_pages"] (the first page stays in calls["tools/list"]).
LIST_MAX_PAGES = 64
# Optional key of the API change declaration: lines of `netops connection` that the release changes on purpose.
CONNECTION = "connection"
# Metadata shared by successful tool replies, including tools outside the upgrade smoke sample.
SUCCESSFUL_RESPONSES = "successful_responses"
# Admin write profiles a release adds behind the existing Admin tools (documentation for the review: platform/profile
# -> object); they change no served tool definition and excuse no difference of tools/list or of a response.
ADMIN_PROFILES = "admin_profiles"
# Optional key written by the generator: the fingerprints of the two compared API views (definitions and responses
# without dynamic values) that the reviewed sections were carried for; the generator carries the sections only on a match.
INPUTS = "inputs"
# The CA lifetime lines that `netops connection` prints last (`ca_notice` of src/netops/certificates.py, the same
# text in 1.0.13 and 1.0.14): only these lines carry the remaining days and are left out of the comparison.
CA_ROTATE_HINT = "stop the instance, run `docker compose run --rm netops ca rotate`, export the new CA and update every client"
CA_LIFETIME = re.compile(r"Instance CA (?:valid until \d{4}-\d{2}-\d{2} \(\d+ days\)\.(?: Rotate it now: %s\.)?"
                         r"|expired on \d{4}-\d{2}-\d{2}; %s\.)" % (re.escape(CA_ROTATE_HINT), re.escape(CA_ROTATE_HINT)))


def _api_changes():
    # The shared reader itself imports verify_state, so resolve it only after module initialization.
    if __package__ and "." in __package__:
        from .. import api_changes
    else:
        # Standalone acceptance scripts run with only the acceptance directory on the import path.
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        try:
            import api_changes
        finally:
            sys.path.pop(0)
    return api_changes


def __getattr__(name):
    if name == "DECLARATION_SECTIONS":
        return tuple(sorted(_api_changes().SECTIONS - {"from", "to", "changes", INPUTS}))
    raise AttributeError(name)


def post(url, body, token=None, session=None, context=None):
    host, port, path = re.match(r"https://([^/:]+):(\d+)(/.*)", url).groups()
    connection = http.client.HTTPSConnection(host, int(port), context=context, timeout=30)
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": PROTOCOL}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if session:
        headers["Mcp-Session-Id"] = session
    try:
        connection.request("POST", path, body=json.dumps(body).encode(), headers=headers)
        response = connection.getresponse()
        raw = response.read()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, raw
    finally:
        connection.close()


_BLACKBOX = []


def blackbox():
    """blackbox.py next to this file: one normalisation of the event stream for both tools."""
    if not _BLACKBOX:
        spec = importlib.util.spec_from_file_location("netops_acceptance_blackbox", Path(__file__).with_name("blackbox.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _BLACKBOX.append(module)
    return _BLACKBOX[0]


def decode(headers, raw, request_id):
    """The reply to the request with this id: any line ending of an event stream, announcements before it skipped, a
    reply of another id (or none) a ValueError."""
    return blackbox().decode_rpc(headers, raw, request_id)


def exchange(url, body, token, session, context):
    """One JSON-RPC call as {"http": status, "reply": decoded reply or None}. A failure (transport error, HTTP error,
    reply that is not the answer to this call) stays in this entry: reply None and, for the first and the last
    kind, "error"; the other calls of the capture are not affected. Returns the entry and the response headers."""
    try:
        status, headers, raw = post(url, body, token=token, session=session, context=context)
    except (OSError, http.client.HTTPException) as error:
        return {"http": None, "reply": None, "error": "transport: " + type(error).__name__}, {}
    entry = {"http": status, "reply": None}
    if status == 200:
        try:
            entry["reply"] = decode(headers, raw, body["id"])
        except ValueError as error:
            entry["error"] = "undecodable reply: %s" % error
    return entry, headers


def following_cursor(entry):
    cursor = (((entry.get("reply") or {}).get("result") or {}).get("nextCursor")) if isinstance(entry, dict) else None
    return cursor if isinstance(cursor, str) and cursor else None


def mcp(args):
    token = Path(args.token_file).read_text().strip()
    context = ssl.create_default_context(cafile=args.ca)
    result = {"probes": {}, "calls": {}}
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": PROTOCOL, "capabilities": {},
                       "clientInfo": {"name": "netops-upgrade-check", "version": "1"}}}
    result["probes"]["no_token"] = post(args.url, init, context=context)[0]
    result["probes"]["wrong_token"] = post(args.url, init, token="x" * len(token), context=context)[0]
    entry, headers = exchange(args.url, init, token, None, context)
    result["probes"]["token"] = entry["http"]
    if entry["http"] == 200:
        result["calls"]["initialize"] = entry
        session = headers.get("mcp-session-id")
        post(args.url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, token=token, session=session, context=context)
        number = 1

        def call(method, params):
            nonlocal number
            number += 1
            return exchange(args.url, {"jsonrpc": "2.0", "id": number, "method": method, "params": params},
                            token, session, context)[0]

        for method in ("tools/list", "prompts/list"):
            first = result["calls"][method] = call(method, {})
            more, requested, cursor = [], set(), following_cursor(first)
            # A cursor that was asked for before (a cycle) or the page limit ends the capture; the reader reports both.
            while cursor is not None and cursor not in requested and len(more) < LIST_MAX_PAGES:
                requested.add(cursor)
                more.append(call(method, {"cursor": cursor}))
                cursor = following_cursor(more[-1])
            if more:
                result["calls"][method + "_pages"] = more
        for name, tool, arguments in (
                ("helper_status", "helper_status", {}),
                ("audit_status", "audit_status", {}),
                ("admin_status", "admin_status", {"request_id": "upgrade-check-request"}),
                ("target_scope", "target_scope", {"target": args.target}),
                ("read_query_catalog", "read_query_catalog", {}),
                ("ssh_read_not_enrolled", "ssh_read", {"target": "not-enrolled.example.invalid", "platform": "linux", "query": "kernel"})):
            result["calls"][name] = call("tools/call", {"name": tool, "arguments": arguments})
        pages, offset = [], 0
        while len(pages) < CATALOG_MAX_PAGES:
            page = call("tools/call", {"name": CATALOG, "arguments": {"offset": offset, "limit": CATALOG_PAGE_LIMIT}})
            pages.append(page)
            following = (((page["reply"] or {}).get("result") or {}).get("structuredContent") or {}).get("next_offset")
            if type(following) is not int or following <= offset:
                break
            offset = following
        result["calls"][CATALOG + "_pages"] = pages
    Path(args.out).write_text(json.dumps(result, indent=1, sort_keys=True))
    return 0 if result["probes"]["token"] == 200 else 1


def manifest(path):
    return {row[0]: row[1:] for row in json.loads(Path(path).read_text())}


def tar_members(path):
    with tarfile.open(path) as archive:
        return {m.name.removeprefix("./"): archive.extractfile(m).read() for m in archive.getmembers() if m.isfile()}


def json_type(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    return {str: "string", list: "array", dict: "object"}.get(type(value), type(value).__name__)


def json_equal(a, b):
    """Equality of two JSON values by type: true is not 1, false is not 0, null is not absent, at any depth.
    Numbers compare by value, so 1 and 1.0 are the same JSON number."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b))
    return json_type(a) == json_type(b) and a == b


def strip_dynamic(value, product, path=()):
    """The value with its dynamic parts masked: only at the approved paths of DYNAMIC_PATHS and only when they have the
    approved JSON type, so `<dynamic:number>` keeps the type; the product version is masked at the path `version`."""
    if isinstance(value, dict):
        stripped = {}
        for key, item in value.items():
            here = path + (key,)
            if here == PRODUCT_PATH and type(item) is str and item == product:
                stripped[key] = "<product>"
            elif json_type(item) in DYNAMIC_PATHS.get(here, ()):
                stripped[key] = "<dynamic:%s>" % json_type(item)
            else:
                stripped[key] = strip_dynamic(item, product, here)
        return stripped
    if isinstance(value, list):
        return [strip_dynamic(item, product, path + ("*",)) for item in value]
    return value


def tool_payload(reply, product):
    result = (reply or {}).get("result") or {}
    is_error = result.get("isError", False)  # kept as sent: true is not 1 and false is not 0
    blocks = result.get("content")
    blocks = blocks if isinstance(blocks, list) else []
    if "structuredContent" in result:
        content = result["structuredContent"]  # null is a value, not an absent key
    elif is_error:
        # Index unstructured error blocks so the comparison can pin an added block
        # and still compare the original error text and block type.
        content = {str(index): block for index, block in enumerate(blocks)}
    else:
        texts = [c.get("text", "") if isinstance(c, dict) else "" for c in blocks]
        try:
            content = [json.loads(t) for t in texts]
        except ValueError:
            content = texts
    return {"isError": is_error, "content": strip_dynamic(content, product)}


def payload_failed(payload):
    """True unless isError is the JSON value false (an absent isError reads as false)."""
    return payload["isError"] is not False


def refused_not_enrolled(payload):
    """True for the concrete refusal of an alias that is not enrolled: an error reply that carries its text."""
    def strings(value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for item in value.values():
                yield from strings(item)
        elif isinstance(value, list):
            for item in value:
                yield from strings(item)
    return isinstance(payload, dict) and payload.get("isError") is True \
        and any(NOT_ENROLLED_REFUSAL in text for text in strings(payload.get("content")))


def release(version):
    if not isinstance(version, str):
        return None
    match = re.fullmatch(r"([0-9]+[.][0-9]+[.][0-9]+)(?:-[0-9A-Za-z.-]+)?(?:[+][0-9A-Za-z.-]+)?", version)
    return tuple(map(int, match[1].split("."))) if match else None


def seals_state(transition):
    """True for an upgrade from a release with plain private files to 1.0.22 or later."""
    old, new = (release(version) for version in transition)
    return old is not None and new is not None and old < SEALING_RELEASE <= new


def expected_header(path):
    return TOKEN_RECORD if path in TOKEN_FILES else SEALED


def header_kind(raw):
    """The at-rest format of a private file, never any of its content."""
    if raw.startswith(SEALED_MAGIC):
        return SEALED
    if raw.startswith(TOKEN_PREFIX):
        return TOKEN_RECORD
    return "plain"


def state_headers(root):
    """At-rest formats of the files that 1.0.22 encrypts (run inside the container on the state volume)."""
    base = Path(root)
    found = {}
    for path in sorted(base.rglob("*")):
        name = path.relative_to(base).as_posix()
        if SEALED_FILE.fullmatch(name) and path.is_file() and not path.is_symlink():
            with path.open("rb") as stream:
                found[name] = header_kind(stream.read(len(TOKEN_PREFIX)))
    return found


def unsealed(manifest, headers):
    """Private files of an upgraded 1.0.22 state that are not stored in their encrypted format."""
    return sorted(path for path in manifest if SEALED_FILE.fullmatch(path)
                  and headers.get(path) != expected_header(path))


def diff_manifest(old, new, may_change, *, upgrade=None, sealed=None):
    """Differences of two state manifests; sealed (the at-rest formats of the new state) permits the encryption."""
    problems = []
    for path in sorted(set(old) | set(new)):
        audit = path.startswith("gateway/audit/") and path.endswith(".jsonl")
        if path not in new:
            problems.append("missing " + path)
        elif path not in old:
            if upgrade == ("1.0.18", "1.0.19") and path == "helper/pseudonym.key":
                # The manifest generator (STATE_MANIFEST in docs/quickstart-1.0.md) asserts
                # st_nlink == 1 for every regular file, so a digest means a single-link regular file.
                if new[path][:4] != [51001, 51001, 0o600, 32] or new[path][4] is None:
                    problems.append("unsafe private file " + path)
            elif sealed is not None and path == STATE_KEY_RECORD:
                if new[path][:3] != [GATEWAY_UID, GATEWAY_UID, 0o600] or new[path][4] is None:
                    problems.append("unsafe private file " + path)
            elif not audit:
                problems.append("new " + path)
        elif old[path] == new[path]:
            continue
        elif old[path][:3] != new[path][:3]:
            problems.append("owner/mode " + (path or "."))
        elif sealed is not None and SEALED_FILE.fullmatch(path):
            if sealed.get(path) != expected_header(path):
                problems.append("not encrypted " + path)
        elif not (audit or path in may_change):
            problems.append("changed " + path)
    return problems


def disclosure_files(manifest):
    return {path: entry for path, entry in manifest.items()
            if path in {"gateway/security-modes.json", "gateway/security-modes.audit.jsonl"}
            or (path.startswith("helper/") and path.endswith(".disclosure"))}


def load_api_changes(path, env):
    if not path or not Path(path).is_file():
        return [], [], None
    raw = Path(path).read_bytes()
    info = {"file": Path(path).name, "sha256": hashlib.sha256(raw).hexdigest()}
    def unique(pairs):
        names = [k for k, _ in pairs]
        if len(names) != len(set(names)):
            raise ValueError("repeated key %s" % sorted({k for k in names if names.count(k) > 1}))
        return dict(pairs)

    try:
        doc = json.loads(raw, object_pairs_hook=unique)
    except ValueError as error:
        return [], ["declaration is not JSON: %s" % error], info
    reader = _api_changes()
    if not isinstance(doc, dict) or not {"from", "to", "changes"} <= doc.keys() <= reader.SECTIONS \
            or not isinstance(doc["changes"], list):
        return [], ["declaration requires from, to, changes (list) and permits optional keys: " +
                    ", ".join(sorted(reader.SECTIONS - {"from", "to", "changes"}))], info
    problems = connection_declaration_problems(doc.get(CONNECTION, []))
    behavior = doc.get("behavior", [])
    if not isinstance(behavior, list):
        problems.append("behavior must be a list")
    else:
        try:
            reader._behavior(behavior)
        except ValueError as error:
            problems.append("invalid behavior: %s" % error)
    inputs = doc.get(INPUTS, {"before": "0" * 64, "after": "0" * 64})
    if not isinstance(inputs, dict) or set(inputs) != {"before", "after"} or not all(
            isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) for v in inputs.values()):
        problems.append("%s must be an object with the sha256 fingerprints before and after" % INPUTS)
    if not isinstance(doc.get("source_registrations", {}), dict):
        problems.append("source_registrations must be an object")
    profiles = doc.get(ADMIN_PROFILES, {})
    if not isinstance(profiles, dict) or not all(
            isinstance(name, str) and re.fullmatch(r"[a-z0-9-]+/[a-z0-9-]+", name) and isinstance(entry, dict) and entry
            for name, entry in profiles.items()):
        problems.append("%s must map platform/profile to a non-empty object" % ADMIN_PROFILES)
    if (doc["from"], doc["to"]) != (env["FROM_VERSION"], env["TO_VERSION"]):
        problems.append("declaration is for %s -> %s, not %s -> %s" % (doc["from"], doc["to"], env["FROM_VERSION"], env["TO_VERSION"]))
    items, seen = [], set()
    for item in doc["changes"]:
        text = json.dumps(item, sort_keys=True)
        if not isinstance(item, dict) or not {"tool", "kind", "reason"} <= set(item) \
                or not all(isinstance(item[k], str) and item[k].strip() for k in ("tool", "kind", "reason")):
            problems.append("item must have non-empty tool, kind, reason: %s" % text)
            continue
        if item["kind"] not in API_KINDS:
            problems.append("change kind %r not allowed for %s" % (item["kind"], item["tool"]))
            continue
        if PLACEHOLDER_REASON.search(item["reason"]):
            problems.append("reason of %s %s is an unreviewed placeholder" % (item["tool"], item["kind"]))
            continue
        allowed = {"tool", "kind", "reason", "breaking"} | (set(KEY_FIELDS) if item["kind"] != "added" else set())
        fields = {f: item.get(f, [] if f == "removed_keys" else {}) for f in KEY_FIELDS if f in allowed}
        if set(item) - allowed or not isinstance(item.get("breaking", False), bool) \
                or not isinstance(fields.get("removed_keys", []), list) \
                or not all(isinstance(fields[f], dict) and all(valid_expectation(e) for e in fields[f].values())
                           for f in VALUE_FIELDS if f in fields) \
                or not all(isinstance(p, str) and p.startswith("/") for v in fields.values() for p in v) \
                or (item["kind"] != "added" and not any(fields.values())):
            problems.append("invalid item %s: %s" % (item["kind"], text))
            continue
        keys = [(item["tool"], "added", "", "")] if item["kind"] == "added" else \
            [(item["tool"], item["kind"], f, p) for f, v in fields.items() for p in v]
        repeated = [k for k in keys if k in seen]
        if repeated:
            problems.append("repeated item %s" % " ".join(x for x in repeated[0] if x))
            continue
        seen.update(keys)
        items.append(item)
    info["changes"] = doc["changes"]
    if CONNECTION in doc:
        info[CONNECTION] = doc[CONNECTION]
    if SUCCESSFUL_RESPONSES in doc:
        successful = doc[SUCCESSFUL_RESPONSES]
        if valid_successful_responses(successful):
            info[SUCCESSFUL_RESPONSES] = successful
        else:
            problems.append("invalid " + SUCCESSFUL_RESPONSES)
    return items, problems, info


def valid_successful_responses(entry):
    if not isinstance(entry, dict) or set(entry) != {"tools", "added_keys", "reason"}:
        return False
    reason = entry["reason"]
    if not isinstance(reason, str) or not reason.strip() or PLACEHOLDER_REASON.search(reason):
        return False
    for key in ("tools", "added_keys"):
        values = entry[key]
        if not isinstance(values, list) or not values or not all(isinstance(value, str) and value.strip() for value in values):
            return False
        if len(set(values)) != len(values):
            return False
    return all(pointer.startswith("/") for pointer in entry["added_keys"])


def connection_declaration_problems(lines):
    """Problems of the optional list of declared `netops connection` lines: {"from", "to", "reason"} each."""
    if not isinstance(lines, list):
        return ["%s must be a list" % CONNECTION]
    problems, seen = [], set()
    for item in lines:
        text = json.dumps(item, sort_keys=True)
        if not isinstance(item, dict) or set(item) != {"from", "to", "reason"} \
                or not all(isinstance(item[k], str) and item[k].strip() for k in ("from", "to", "reason")) \
                or item["from"] == item["to"] or "\n" in item["from"] + item["to"]:
            problems.append("%s item must have exactly a non-empty one-line from and a different to, and a reason: %s"
                            % (CONNECTION, text))
        elif PLACEHOLDER_REASON.search(item["reason"]):
            problems.append("reason of %s line %r is an unreviewed placeholder" % (CONNECTION, item["from"]))
        elif item["from"] in seen:
            problems.append("repeated %s line %r" % (CONNECTION, item["from"]))
        else:
            seen.add(item["from"])
    return problems


def ca_lifetime_line(line):
    return CA_LIFETIME.fullmatch(line) is not None


def line_ranges(numbers):
    """Line numbers as "3" or "3-5"; "none" for an empty range."""
    if not numbers:
        return "none"
    return str(numbers[0]) if len(numbers) == 1 else "%d-%d" % (numbers[0], numbers[-1])


def compare_connection(before, after, info, problems):
    """`netops connection` FROM and TO, without the lines of the CA lifetime, are equal once each declared FROM
    line is replaced by its TO line. One declaration replaces exactly one occurrence of its FROM line: the first
    occurrence not yet used by an earlier declaration. Every declared line must occur; an invalid declaration
    excuses nothing. The detail names only line numbers, counts and the index of a declaration in `connection`
    with the reason it is stale, never the content of an output line or of a declared line."""
    numbered_before = [(n, line) for n, line in enumerate(before, start=1) if not ca_lifetime_line(line)]
    numbered_after = [(n, line) for n, line in enumerate(after, start=1) if not ca_lifetime_line(line)]
    expected = [line for _, line in numbered_before]
    compared = [line for _, line in numbered_after]
    declared = [] if problems else list((info or {}).get(CONNECTION, []))
    stale, used = [], set()
    for index, item in enumerate(declared):
        position = next((i for i, line in enumerate(expected) if line == item["from"] and i not in used), None)
        reasons = []
        if position is None:
            reasons.append("from not in FROM")
        if item["to"] not in compared:
            reasons.append("to not in TO")
        if reasons:
            stale.append("%s[%d]: %s" % (CONNECTION, index, ", ".join(reasons)))
            continue
        used.add(position)
        expected[position] = item["to"]
    ok = expected == compared and len(compared) > 0 and not stale
    detail = "%d lines without CA days; declared changed lines: %d; stale declaration: %s" % (
        len(compared), len(declared) - len(stale),
        "%s (index in %s, content not shown)" % ("; ".join(stale), CONNECTION) if stale else "none")
    if expected != compared:
        differences = []
        matcher = difflib.SequenceMatcher(None, expected, compared, autojunk=False)
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                continue
            lines_from = [numbered_before[i][0] for i in range(i1, i2)]
            lines_to = [numbered_after[j][0] for j in range(j1, j2)]
            differences.append("FROM line %s (%d) -> TO line %s (%d)" % (
                line_ranges(lines_from), len(lines_from), line_ranges(lines_to), len(lines_to)))
        detail += "; undeclared difference (line numbers of the output, content not shown): %s" % "; ".join(differences)
    if problems and (info or {}).get(CONNECTION):
        detail += "; declaration invalid, declared lines not applied"
    return ok, detail


def fingerprint(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def short_scalar(value):
    return value is None or isinstance(value, (bool, int, float)) or isinstance(value, str) and len(value) <= SHORT_SCALAR


def valid_expectation(e):
    return isinstance(e, dict) and "sha256" in e and set(e) <= {"sha256", "value"} \
        and isinstance(e["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", e["sha256"]) is not None


def value_at(doc, pointer):
    for part in pointer.split("/")[1:]:
        doc = doc[part.replace("~1", "/").replace("~0", "~")]
    return doc


def expectation_ok(e, value):
    return e["sha256"] == fingerprint(value) and (
        json_equal(e["value"], value) if "value" in e else not short_scalar(value))


METHOD_NOT_FOUND = -32601


def unsupported_rpc(page):
    """True only for the explicit answer of a server that does not implement the method: a JSON-RPC error reply with
    code -32601 (method not found) to a request that was delivered (HTTP 200). An HTTP error, a transport error, an
    undecodable reply or a reply of another request id has no such reply and is not this answer."""
    reply = page.get("reply") if isinstance(page, dict) else None
    error = reply.get("error") if isinstance(reply, dict) else None
    return isinstance(page, dict) and page.get("http", 200) == 200 and isinstance(error, dict) \
        and type(error.get("code")) is int and error["code"] == METHOD_NOT_FOUND


def listed(calls, method, key, required):
    """The objects of tools/list or prompts/list over every captured page and the problems of the page chain. The
    first page is calls[method]; the continuation follows nextCursor in calls[method + "_pages"]. A capture without the
    call is a problem. Only a server that answers the first prompts/list with the explicit "method not found" error
    lists no prompts; any other failure of a page (HTTP or transport error, reply of another id, other error reply) is
    a problem of the capture."""
    pages = ([calls[method]] if method in calls else []) + list(calls.get(method + "_pages") or [])
    if not pages:
        return [], ["%s was not captured" % method]  # no capture at all is no answer, not even "method not found"
    items, problems, requested = [], [], {None}
    for number, page in enumerate(pages, start=1):
        result = ((page.get("reply") or {}).get("result")) if isinstance(page, dict) and isinstance(page.get("reply"), dict) else None
        found = result.get(key) if isinstance(result, dict) else None
        if not isinstance(found, list):
            if number == 1 and not required and unsupported_rpc(page):
                return [], []
            return items, problems + ["%s page %d has no %s list (HTTP error, transport error, foreign reply id or "
                                      "error reply)" % (method, number, key)]
        items += found
        cursor = result.get("nextCursor")
        if cursor is None:
            if number < len(pages):
                problems.append("%s page %d ends the list but page %d follows" % (method, number, number + 1))
            break
        if not isinstance(cursor, str) or not cursor:
            problems.append("%s page %d has an invalid nextCursor" % (method, number))
            break
        if cursor in requested:
            problems.append("%s page %d repeats a cursor (cycle)" % (method, number))
            break
        requested.add(cursor)
        if number == len(pages):
            problems.append("%s page %d continues with nextCursor but the next page was not captured" % (method, number))
    return items, problems


_REGISTRY = []


def product_tools():
    """The tool names every role registers, read from the product's own registries (the tool tables of Helper, Auditor
    and Admin, as release/support_matrix.py reads them) in the tree this file belongs to: role -> sorted names."""
    if not _REGISTRY:
        root = Path(__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location("netops_acceptance_support_matrix", root / "release" / "support_matrix.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        by_role = {role: sorted(names) for role, names in module.tool_names_by_role(root).items()}
        if not by_role or not all(by_role.values()):
            raise ValueError("a role registers no tool")
        _REGISTRY.append(by_role)
    return _REGISTRY[0]


def required_tools():
    """Every tool name that the registries of the roles require in tools/list (the gateway serves all roles)."""
    return sorted(set().union(*product_tools().values()))


def definitions(m, required=None):
    """Tools, prompts and server capabilities of one capture and the problems that make the capture unusable: a list
    that is missing, an error or empty, a name that is not a usable string for its role, a name defined twice (a tool
    named like a prompt object or the capabilities included), a cursor that cycles or whose page is missing, a tool
    that its role registers (required_tools(), or the names given as `required`) and the list lacks."""
    calls = m.get("calls", {})
    found, problems = {}, []
    tools, tool_issues = listed(calls, "tools/list", "tools", True)
    problems += tool_issues
    if not tools and not tool_issues:
        problems.append("tools/list lists no tool")
    prompts, issues = listed(calls, "prompts/list", "prompts", False)
    problems += issues

    def add(method, number, entry, prefix):
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not name.strip():
            problems.append("%s entry %d has no usable name" % (method, number))
        elif prefix == "" and (name.startswith(PROMPT_PREFIX) or name == CAPABILITIES):
            problems.append("%s: tool name %s is reserved for a prompt or the capabilities" % (method, name))
        elif prefix + name in found:
            problems.append("%s: %s is defined more than once" % (method, prefix + name))
        else:
            found[prefix + name] = entry

    for number, entry in enumerate(tools, start=1):
        add("tools/list", number, entry, "")
    if tools and not tool_issues:
        try:
            wanted = required_tools() if required is None else list(required)
        except (OSError, SyntaxError, ValueError) as error:
            wanted = []
            problems.append("the product tool registry cannot be read: %s" % error)
        absent = [name for name in wanted if name not in found]
        if absent:
            problems.append("tools/list lacks the tools of the roles: %s" % ", ".join(absent))
    for number, entry in enumerate(prompts, start=1):
        add("prompts/list", number, entry, PROMPT_PREFIX)
    initialize = calls.get("initialize")
    if initialize is not None:
        reply = initialize.get("reply") if isinstance(initialize, dict) else None
        result = reply.get("result") if isinstance(reply, dict) else None
        capabilities = result.get("capabilities") if isinstance(result, dict) else None
        if isinstance(capabilities, dict):
            found[CAPABILITIES] = capabilities
        else:
            problems.append("initialize has no capabilities object")
    return found, problems


def tool_definitions(m):
    """Tools, prompts and server capabilities of one capture; a server without prompts lists none."""
    return definitions(m)[0]


def definition_problems(m):
    return definitions(m)[1]


def tool_names(m):
    return sorted(tool_definitions(m))


def pointer_diff(a, b, path=""):
    if isinstance(a, dict) and isinstance(b, dict):
        out = {f: [] for f in KEY_FIELDS}
        for k in sorted(set(a) | set(b)):
            p = path + "/" + k.replace("~", "~0").replace("/", "~1")
            if k not in a:
                out["added_keys"].append(p)
            elif k not in b:
                out["removed_keys"].append(p)
            else:
                for f, v in pointer_diff(a[k], b[k], p).items():
                    out[f] += v
        return out
    return {"added_keys": [], "removed_keys": [], "changed_keys": [] if json_equal(a, b) else [path]}


CATALOG_PAGE_FIELDS = ("queries", "query_metadata", "offset", "returned", "next_offset")


def catalog_content(entry, label, problems):
    """The structured content of one successful catalogue reply with checked types, or None. A boolean is not a
    number; the entries and the metadata of a page agree with its `returned` count."""
    if not isinstance(entry, dict) or entry.get("http", 200) != 200 or not isinstance(entry.get("reply"), dict):
        problems.append("%s: no successful reply" % label)
        return None
    result = entry["reply"].get("result")
    content = result.get("structuredContent") if isinstance(result, dict) else None
    if not isinstance(content, dict) or result.get("isError", False) is not False:
        problems.append("%s: error reply or no structured content" % label)
        return None
    start = len(problems)
    for field in ("offset", "returned", "total"):
        if type(content.get(field)) is not int:
            problems.append("%s: %s is not an integer" % (label, field))
    if "next_offset" not in content:
        problems.append("%s: next_offset is missing" % label)
    elif content["next_offset"] is not None and type(content["next_offset"]) is not int:
        problems.append("%s: next_offset is neither an integer nor null" % label)
    queries = content.get("queries")
    if not isinstance(queries, dict) or not all(isinstance(names, dict) for names in queries.values()):
        problems.append("%s: queries is not an object of objects" % label)
    elif "query_metadata" in content:
        metadata = content["query_metadata"]
        if not isinstance(metadata, dict) or not all(isinstance(names, dict) for names in metadata.values()) \
                or {(p, q) for p, names in metadata.items() for q in names} != {(p, q) for p, names in queries.items() for q in names}:
            problems.append("%s: query_metadata does not describe exactly the queries of the page" % label)
    if len(problems) == start and content["returned"] != sum(len(names) for names in queries.values()):
        problems.append("%s: returned does not equal the number of queries" % label)
    return content if len(problems) == start else None


def catalog_check(m):
    """The merged catalogue of one capture and its problems. The pages (limit 100) are consecutive: the first starts at
    offset 0, each continues at the offset and next_offset the previous one announced, the last announces none, no
    query repeats, `total` equals the entries. The default reply (no arguments) must be a successful first page with
    offset 0 and the same total, revision and entries, in order, as the first rows of the paged catalogue."""
    calls = m.get("calls", {})
    pages = calls.get(CATALOG + "_pages") or []
    problems, merged, rows, expected, last, fields = [], {}, [], 0, None, None
    if not pages:
        problems.append("no catalogue page")
    for number, entry in enumerate(pages, start=1):
        content = catalog_content(entry, "page %d" % number, problems)
        if content is None:
            break
        if fields is None:
            fields = set(content)
        elif set(content) != fields:
            problems.append("page %d carries other fields than page 1 (%s)" % (
                number, ", ".join(sorted(set(content) ^ fields))))
            break
        if content["offset"] != expected:
            problems.append("page %d starts at offset %d, expected %d" % (number, content["offset"], expected))
        for platform, names in content["queries"].items():
            for query, value in names.items():
                if (platform, query) in rows:
                    problems.append("page %d repeats the query %s/%s" % (number, platform, query))
                rows.append((platform, query))
                merged.setdefault("queries", {}).setdefault(platform, {})[query] = value
                if "query_metadata" in content:
                    merged.setdefault("query_metadata", {}).setdefault(platform, {})[query] = content["query_metadata"][platform][query]
        for key, value in content.items():
            if key not in CATALOG_PAGE_FIELDS and not json_equal(merged.setdefault(key, value), value):
                problems.append("page %d changes %s" % (number, key))
        expected += content["returned"]
        last = content["next_offset"]
        if number < len(pages) and last != expected:
            problems.append("page %d announces next_offset %r, expected %d" % (number, last, expected))
    else:
        if pages and last is not None:
            problems.append("the last page announces next_offset %r" % (last,))
        if pages and not problems and not (merged.get("total") == expected == len(rows)):
            problems.append("total %r, returned %d and %d queries differ" % (merged.get("total"), expected, len(rows)))
        default = catalog_content(calls.get(CATALOG), "default reply", problems) if not problems else None
        if default is not None:
            first = [(p, q) for p, names in default["queries"].items() for q in names]
            if default["offset"] != 0:
                problems.append("default reply starts at offset %d" % default["offset"])
            if first != rows[:len(first)]:
                problems.append("default reply is not the first rows of the paged catalogue")
            elif not all(json_equal(default["queries"][p][q], merged["queries"][p][q]) for p, q in first) or (
                    "query_metadata" in default and "query_metadata" in merged and not all(
                        json_equal(default["query_metadata"][p][q], merged["query_metadata"][p][q]) for p, q in first)):
                problems.append("default reply differs from the paged catalogue in a query or its metadata")
            if default["next_offset"] != (len(first) if len(first) < len(rows) else None):
                problems.append("default reply announces next_offset %r for %d of %d queries" % (
                    default["next_offset"], len(first), len(rows)))
            other = {k: v for k, v in default.items() if k not in CATALOG_PAGE_FIELDS}
            wanted = {k: v for k, v in merged.items() if k not in CATALOG_PAGE_FIELDS}
            if not json_equal(other, wanted):
                problems.append("default reply differs from the pages in total, revision or another field")
            if ("query_metadata" in default) != ("query_metadata" in merged):
                problems.append("default reply and pages differ in carrying query_metadata")
    return (None if problems else {"isError": False, "content": merged}), problems


def catalog_payload(m):
    return catalog_check(m)[0]


def catalog_problems(m):
    return catalog_check(m)[1]


def reply_result(m, name):
    """The result of a captured call, or None when the call has no usable reply (HTTP error, undecodable reply)."""
    entry = (m.get("calls") or {}).get(name)
    reply = entry.get("reply") if isinstance(entry, dict) else None
    result = reply.get("result") if isinstance(reply, dict) else None
    return result if isinstance(result, dict) and result else None


def compare_mcp(mf, mt, from_version, to_version, items, problems):
    declared, expected, new_values = set(), {}, {}
    for item in items:
        if item["kind"] == "added":
            declared.add((item["tool"], "added", "", ""))
        else:
            declared |= {(item["tool"], item["kind"], f, p) for f in KEY_FIELDS for p in item.get(f, [])}
            expected.update({(item["tool"], item["kind"], f, p): e for f in VALUE_FIELDS for p, e in item.get(f, {}).items()})
    # TO must list every tool the roles register. FROM may lack tools that TO adds: they show up as added and must be
    # declared, so a tool missing on both sides is still reported (by TO).
    (df, problems_f), (dt, problems_t) = definitions(mf, ()), definitions(mt)
    observed_t = {(t, "added", "", "") for t in set(dt) - set(df)}
    removed = sorted(set(df) - set(dt))
    for t in sorted(set(df) & set(dt)):
        for f, v in pointer_diff(df[t], dt[t]).items():
            for p in v:
                observed_t.add((t, "definition", f, p))
                if f in VALUE_FIELDS:
                    new_values[(t, "definition", f, p)] = value_at(dt[t], p)
    observed_r, errors, incomplete, gaps = set(), [], [], []
    for name, tool in COMPARED:
        if tool == CATALOG:
            (a, issues_f), (b, issues_t) = catalog_check(mf), catalog_check(mt)
            gaps += ["%s FROM: %s" % (name, issue) for issue in issues_f] + ["%s TO: %s" % (name, issue) for issue in issues_t]
            if a is None or b is None:
                incomplete.append(name)
                continue
        else:
            if any(reply_result(m, name) is None for m in (mf, mt)):
                incomplete.append(name)
                continue
            a = tool_payload((mf.get("calls", {}).get(name) or {}).get("reply"), from_version)
            b = tool_payload((mt.get("calls", {}).get(name) or {}).get("reply"), to_version)
        refusal = name == "ssh_read_not_enrolled" and not (refused_not_enrolled(a) and refused_not_enrolled(b))
        if refusal or (name != "ssh_read_not_enrolled" and payload_failed(b)) or not json_equal(a["isError"], b["isError"]):
            errors.append(name)
        if refusal:
            gaps.append("%s: %s without the concrete refusal %r" % (name, " and ".join(
                side for side, payload in (("FROM", a), ("TO", b)) if not refused_not_enrolled(payload)), NOT_ENROLLED_REFUSAL))
        for f, v in pointer_diff(a["content"], b["content"]).items():
            for p in v:
                observed_r.add((tool, "response", f, p))
                if f in VALUE_FIELDS and p.startswith("/"):
                    new_values[(tool, "response", f, p)] = value_at(b["content"], p)
    wrong = {k for k, e in expected.items() if k in new_values and not expectation_ok(e, new_values[k])}
    wrong_t = {k for k in wrong if k[1] != "response"}
    wrong_r = wrong - wrong_t
    show = lambda keys: sorted(" ".join(x for x in k if x) for k in keys) or "none"
    decl_t = {k for k in declared if k[1] != "response"}
    decl_r = {k for k in declared if k[1] == "response"}
    breaking = sorted({i["tool"] for i in items if i.get("breaking")})
    tools_ok = not problems and bool(df) and bool(dt) and not problems_f and not problems_t \
        and not removed and observed_t == decl_t and not wrong_t
    tools_detail = "FROM %d, TO %d tools, prompts and capabilities; declared: %d; undeclared: %s; removed: %s; stale declaration: %s; different value: %s; BREAKING: %s" % (
        len(df), len(dt), len(observed_t & decl_t), show(observed_t - decl_t), removed or "none",
        show(decl_t - observed_t), show(wrong_t), breaking or "none")
    resp_ok = not problems and bool(mt) and bool(mf) and observed_r == decl_r and not wrong_r and not errors and not incomplete
    resp_detail = "declared: %d; undeclared: %s; stale declaration: %s; different value: %s; error or changed isError: %s; incomplete catalogue: %s" % (
        len(observed_r & decl_r), show(observed_r - decl_r), show(decl_r - observed_r), show(wrong_r), errors or "none", incomplete or "none")
    if problems_f or problems_t:
        tools_detail += "; capture: " + "; ".join(["FROM " + p for p in problems_f] + ["TO " + p for p in problems_t])
    if gaps:
        resp_detail += "; " + "; ".join(gaps)
    if problems:
        tools_detail += "; declaration: " + "; ".join(problems)
        resp_detail += "; declaration: " + "; ".join(problems)
    return tools_ok, tools_detail, resp_ok, resp_detail


def report(args):
    w = Path(args.work)
    env = json.loads((w / "params.json").read_text())
    checks = []

    def check(name, ok, detail=""):
        checks.append({"check": name, "result": "OK" if ok else "FAIL", "detail": detail})

    def read(name, default=""):
        p = w / name
        return p.read_text().strip() if p.exists() else default

    def load(name):
        p = w / name
        return json.loads(p.read_text()) if p.exists() and p.stat().st_size else None

    steps = [line.split(" ", 2) for line in read("steps.log").splitlines() if line]
    failed = [s[1] for s in steps if s[0] != "rc=0"]
    check("procedure-steps", not failed, "failed steps: " + ", ".join(failed) if failed else "%d steps rc 0" % len(steps))

    image_ok = read("to-image-id.txt") == read("to-expected-image-id.txt") != ""
    version = read("to-version.txt")
    check("TO-version-running", image_ok and version == env["TO_VERSION"],
          "netops version=%r, container on TO image=%s" % (version, image_ok))
    check("health-ready", read("to-health.txt") == "ready", read("to-health.txt"))

    src, restored = w / "backup.tar.source-manifest.json", w / "backup.tar.restored-manifest.json"
    m0 = manifest(src) if src.exists() else {}
    m1 = manifest(w / "m1.json") if (w / "m1.json").exists() else {}
    m2 = manifest(w / "m2.json") if (w / "m2.json").exists() else {}
    check("restore-manifest-identical", src.exists() and restored.exists() and src.read_bytes() == restored.read_bytes() and len(m0) > 5,
          "%d paths" % len(m0))

    transition = env["FROM_VERSION"], env["TO_VERSION"]
    sealing = seals_state(transition)
    headers = (load(HEADERS) or {}) if sealing else None
    unchanged = SEALING_UNCHANGED if sealing else UNCHANGED
    same = [p for p in unchanged if p in m0 and m0.get(p) == m1.get(p) == m2.get(p)]
    ca_same = read("to-ca.pem") == read("from-ca.pem") != ""
    detail = "identical %d/%d (%s), CA output identical=%s" % (len(same), len(unchanged), ",".join(same), ca_same)
    ok = len(same) == len(unchanged) and ca_same
    if sealing:
        # Encrypted at rest instead of byte-identical: same owner and mode, unchanged by the second start, and the
        # original token still authenticates over TLS verified with the original CA (to-mcp.json of second_start_to).
        sealed = [p for p in SEALING_CHANGED if p in m0 and p in m1 and m0[p][:3] == m1[p][:3]
                  and m1.get(p) == m2.get(p) and headers.get(p) == expected_header(p)]
        access = ((load("to-mcp.json") or {}).get("probes") or {}).get("token") == 200
        ok = ok and len(sealed) == len(SEALING_CHANGED) and access
        detail += "; encrypted at rest %d/%d (%s), original token with original CA %s" % (
            len(sealed), len(SEALING_CHANGED), ",".join("%s %s" % (p, expected_header(p)) for p in sealed),
            "accepted" if access else "refused")
    check("CA-key-token-unchanged", ok, detail)

    before, after = (tar_members(w / "backup.tar") if (w / "backup.tar").exists() else {}), \
        (tar_members(w / "after-gw.tar") if (w / "after-gw.tar").exists() else {})
    try:
        c0, c2 = json.loads(before["gateway/config.json"]), json.loads(after["gateway/config.json"])
        declared = {k for k in set(c0) | set(c2) if not (k in c0 and k in c2 and json_equal(c0[k], c2[k]))}
        ok = declared <= {"product_version"} and c2.get("product_version") == env["TO_VERSION"]
        check("configuration-unchanged", ok, "changed keys: %s" % sorted(declared))
    except (KeyError, ValueError) as error:
        check("configuration-unchanged", False, "%s: %s" % (type(error).__name__, error))

    problems = diff_manifest(m0, m1, MAY_CHANGE, upgrade=transition, sealed=headers) if m0 and m1 else ["manifest missing"]
    if sealing and m1:
        problems += ["not encrypted " + p for p in unsealed(m1, headers) if "not encrypted " + p not in problems]
    roles = sorted(p for p in m0 if p.split("/")[0] in ("helper", "auditor", "admin") and m0[p][4] is not None)
    populated = all(any(p.startswith(role + "/") for p in roles) for role in ("helper", "auditor", "admin"))
    check("role-data-unchanged", not problems and populated,
          "%d role files; %s" % (len(roles), "; ".join(problems) or "only allowed changes"))

    segments = sorted(p for p in before if p.startswith("gateway/audit/") and p.endswith(".jsonl"))
    bad = [p for p in segments if not after.get(p, b"").startswith(before[p])]
    new_audit = b"".join(after[p][len(before.get(p, b"")):] for p in sorted(after) if p.startswith("gateway/audit/") and p.endswith(".jsonl"))
    starts = [event.get("payload") for line in new_audit.splitlines()
              if (event := json.loads(line)).get("direction") == "instance_start"]
    start_ok = bool(starts) and all(isinstance(payload, dict) and payload.get("version") == env["TO_VERSION"]
                                    and "upgrade" not in payload for payload in starts)
    check("audit-prefix", bool(segments) and not bad,
          "%d segments, prefix broken: %s" % (len(segments), bad or "none"))
    check("audit-instance-start", start_ok, "%d instance_start records, target version without conversion=%s"
          % (len(starts), start_ok))

    mf, mt = load("from-mcp.json") or {}, load("to-mcp.json") or {}
    if transition == ("1.0.19", "1.0.20"):
        old_scope = ((mf.get("calls", {}).get("target_scope") or {}).get("reply"))
        new_scope = ((mt.get("calls", {}).get("target_scope") or {}).get("reply"))
        old_payload = tool_payload(old_scope, transition[0])
        new_payload = tool_payload(new_scope, transition[1])
        old_modes = old_payload["content"].get("security_modes", {}) if isinstance(old_payload["content"], dict) else {}
        new_modes = new_payload["content"].get("security_modes", {}) if isinstance(new_payload["content"], dict) else {}
        mode_ok = (not payload_failed(old_payload) and not payload_failed(new_payload) and
                   old_modes.keys() == {"admin_gate", "admin_gate_source"} and
                   json_equal(new_modes, {**old_modes, "disclosure": "strict", "disclosure_source": "default"}))
        # A backup capture or baseline approval can publish a sidecar. Starting an
        # upgraded instance leaves stored records and explicit mode settings alone.
        files_ok = bool(m0 and m1 and m2) and disclosure_files(m0) == disclosure_files(m1) == disclosure_files(m2)
        check("disclosure-after-upgrade", mode_ok and files_ok,
              "strict default with unchanged Admin gate in MCP=%s, disclosure files preserved=%s"
              % (mode_ok, files_ok))
    api_items, problems, api_info = load_api_changes(args.api_changes, env)
    tools_ok, tools_detail, resp_ok, resp_detail = compare_mcp(mf, mt, env["FROM_VERSION"], env["TO_VERSION"], api_items, problems)
    def populated_roles(m, product):
        auditor = tool_payload((m.get("calls", {}).get("audit_status") or {}).get("reply"), product)
        admin = tool_payload((m.get("calls", {}).get("admin_status") or {}).get("reply"), product)
        a, d = auditor["content"], admin["content"]
        devices = a.get("devices", []) if isinstance(a, dict) else []
        return (not payload_failed(auditor) and not payload_failed(admin) and
                any(row.get("run_id") is not None and row.get("findings_total", 0) > 0 for row in devices) and
                isinstance(d, dict) and d.get("request_id") == "upgrade-check-request" and
                d.get("change_id") == "a" * 32 and d.get("status") == "finished" and d.get("result") == "confirmed")
    check("nonempty-auditor-admin", all(populated_roles(m, product) for m, product in
          ((mf, env["FROM_VERSION"]), (mt, env["TO_VERSION"]), (load("rollback-mcp.json") or {}, env["FROM_VERSION"]))),
          "Auditor run with findings and completed Admin request resolve before/after/rollback")
    def coverage_gaps(m, product):
        auditor = tool_payload((m.get("calls", {}).get("audit_status") or {}).get("reply"), product)
        rows = auditor["content"].get("devices", []) if isinstance(auditor["content"], dict) else []
        coverage = next((row.get("coverage") for row in rows if row.get("device") == "upgrade-adc"), None) or {}
        return ([gap.get("rule_id") for gap in coverage.get("inherent_gaps", [])] == ["fortiadc.tls.factory-certificate"]
                and [gap.get("reason") for gap in coverage.get("actionable_gaps", [])] == ["visibility:networking"])
    check("auditor-coverage-gaps-after-upgrade", coverage_gaps(mt, env["TO_VERSION"]),
          "the seeded FortiADC run keeps one inherent and one actionable coverage gap in TO")
    tf = tool_names(mf)
    check("mcp-tools-list", tools_ok, tools_detail)
    check("mcp-role-responses", resp_ok, resp_detail)
    probes = mt.get("probes", {})
    check("token-valid-no-token-401", probes == {"no_token": 401, "wrong_token": 401, "token": 200}, json.dumps(probes, sort_keys=True))
    check("connection-identical", *compare_connection(read("from-connection.txt").splitlines(),
                                                      read("to-connection.txt").splitlines(), api_info, problems))

    second = diff_manifest(m1, m2, MAY_CHANGE - {"gateway/config.json", "gateway/server.pem"}) if m1 and m2 else ["manifest missing"]
    check("second-start-changes-nothing", not second and m1.get("gateway/config.json") == m2.get("gateway/config.json"),
          "; ".join(second) or "config.json identical, only allowed appends")

    secrets = [Path(p).read_bytes().strip() for p in args.secret if Path(p).exists()]
    leaks = []
    for name in ("to-logs.txt", "from-logs.txt", "steps.log") + MCP_FILES:
        data = (w / name).read_bytes() if (w / name).exists() else b""
        leaks += [name for s in secrets if s and s in data]
    check("no-token-or-password-in-logs", len(secrets) == len(args.secret) and not leaks and (w / "to-logs.txt").exists(),
          "leaks: %s" % (leaks or "none"))

    rb = load("rollback-mcp.json") or {}
    rb_ok = read("rollback-version.txt") == env["FROM_VERSION"] and read("rollback-health.txt") == "ready" \
        and rb.get("probes", {}).get("token") == 200 and bool(tf) and not definitions(rb, ())[1] \
        and json_equal(tool_definitions(rb), tool_definitions(mf))
    check("rollback-FROM", rb_ok, "version=%r health=%r mcp=%s" % (read("rollback-version.txt"), read("rollback-health.txt"), rb.get("probes")))
    pre_rb = w / "from-before-rollback-manifest.json"
    check("FROM-untouched-until-rollback", pre_rb.exists() and src.exists() and pre_rb.read_bytes() == src.read_bytes(),
          "FROM manifest before rollback = backup manifest")

    ok = all(c["result"] == "OK" for c in checks)
    out = Path(args.out)
    for name in MCP_FILES:
        data = (w / name).read_bytes() if (w / name).exists() else b""
        for s in secrets:
            data = data.replace(s, b"<masked>") if s else data
        if data:
            (out / ("mcp-" + name.removesuffix("-mcp.json") + ".json")).write_bytes(data)
    doc = {"result": "OK" if ok else "FAIL", "params": env, "api_changes": api_info, "checks": checks,
           "steps": [{"rc": s[0][3:], "step": s[1], "seconds": s[2] if len(s) > 2 else ""} for s in steps]}
    (out / "report.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    lines = ["%-4s %-28s %s" % (c["result"], c["check"], c["detail"]) for c in checks]
    lines += ["BREAKING %s %s: %s" % (i["tool"], i["kind"], i["reason"]) for i in api_items if i.get("breaking")]
    lines.append("TOTAL %s: %d/%d OK, FROM %s -> TO %s" % (doc["result"], sum(c["result"] == "OK" for c in checks),
                                                          len(checks), env["FROM_IMAGE"], env["TO_IMAGE"]))
    (out / "summary.txt").write_text("\n".join(lines) + "\n")
    leaks_out = [p.name for p in out.iterdir() for s in secrets if s and s in p.read_bytes()]
    if leaks_out:
        print("SECRET IN OUTPUT: " + ", ".join(leaks_out), file=sys.stderr)
        return 1
    print("\n".join(lines))
    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("mcp")
    p.add_argument("--url", required=True)
    p.add_argument("--ca", required=True)
    p.add_argument("--token-file", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("headers")
    p.add_argument("--root", required=True)
    p = sub.add_parser("report")
    p.add_argument("--work", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--secret", action="append", default=[])
    p.add_argument("--api-changes")
    args = parser.parse_args()
    if args.cmd == "headers":
        print(json.dumps(state_headers(args.root), sort_keys=True))
        return 0
    return mcp(args) if args.cmd == "mcp" else report(args)


if __name__ == "__main__":
    sys.exit(main())
