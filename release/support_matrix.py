#!/usr/bin/env python3
"""Generate and check the support matrix from one evidence overview.

`release/support-evidence.json` is the single source of the support matrix. One row of its
`evidence` list records the platform, build, function (Helper tool, table, catalogue query or
Admin profile), commit, kind of evidence (live, replay or unit), date, release and limits of one
result. The matrix rows reference these rows cell by cell, and the same file carries the
README device table and the host and client qualification by release.

  support_matrix.py --check              report every difference; exit 0 (report mode, before freeze)
  support_matrix.py --check --enforce    the same; exit 1 on any finding (from the freeze on)
  support_matrix.py --generate PART      print a generated part: matrix, devices, hosts,
                                         verified-intro or all
  support_matrix.py --generate docs --output DIR
                                         write README.md and docs/verified-support.md with the
                                         generated parts into DIR (the tree itself is not changed)

The check compares both copies of the matrix (README and docs/verified-support.md) with the
generated block, requires an evidence kind for every cell and operational qualification, a definition for every note marker
and a legend range covering every lettered marker, the canonical platform names, the
registration of every table, tool, query and profile in the code, the list of Admin profiles
awaiting live verification against the profile registry, and the host and client tables.
Only the standard library is used; the Helper registry is read by a child interpreter.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_EVIDENCE = HERE / "support-evidence.json"
README = "README.md"
VERIFIED = "docs/verified-support.md"
KINDS = ("live", "replay", "unit")
# These Helper tools have evidence rows but no column in the normalized read matrix.
TOOLS_WITHOUT_MATRIX_COLUMNS = {"admin_doctor", "history_capture", "config_backup", "topology", "client_inventory"}
NUMBERED = "¹²³⁴⁵⁶⁷⁸⁹"
LETTERED = "ᵃᵇᶜᵈᵉᶠᵍʰⁱʲᵏˡᵐⁿᵒᵖʳˢᵗᵘᵛʷˣʸᶻ"
MARKERS = NUMBERED + LETTERED
DATE = re.compile(r"^20[0-9]{2}-[01][0-9]-[0-3][0-9]$")
COMMIT = re.compile(r"^[0-9a-f]{7,40}$")
RELEASE = re.compile(r"^1\.0\.[0-9]+$")
# Cell words with a defined meaning in the matrix legend.
LEGEND_VOCABULARY = ("✓", "docs", "unit", "–", "replay", "transit", "ARP")
HOST_DOCKER =("rootful", "rootless", "not recorded")
DATE_BASIS = ("measured", "changelog")

# Read by a child interpreter, so that two trees can be checked from one process and no product
# module enters this one. The Helper modules named here use only the standard library.
REGISTRY_PROBE = r"""
import json, sys
root = sys.argv[1]
for part in ("src", "components/netops-core/src", "components/netops-helper/src"):
    sys.path.insert(0, root + "/" + part)
from netops_helper import fortigate_tables, switch_managed, tables
from netops_helper.query_catalog import READ_QUERIES
bindings = {profile: dict(bound) for profile, bound in tables.BINDINGS.items()}
bindings["fortinet"].update(fortigate_tables.QUERIES)
bindings["fortinet:managed_switch"] = switch_managed.TABLES
table_queries = {profile: {table: [query] if query else [] for table, query in bound.items()}
                 for profile, bound in bindings.items()}
for table, family in tables.EXOS_ROUTING_QUERIES:
    if query := tables.exos_routing_query(table, family):
        table_queries["extreme_exos"].setdefault(table, []).append(query)
for profile, bound in tables.ROUTER_BINDINGS.items():
    for table, query in bound.items():
        table_queries[profile].setdefault(table, []).append(query)
for (profile, table), queries in tables.PRIVATE_BINDINGS.items():
    table_queries[profile].setdefault(table, []).extend(sorted(queries))
catalogue = {profile: set(queries) for profile, queries in READ_QUERIES.items()}
for profile, query in tables.PRIVATE_QUERIES:
    catalogue[profile].add(query)
for bound in table_queries.values():
    if "route_all" in bound:
        bound["route"].extend(bound["route_all"])
print(json.dumps({"tables": table_queries,
                  "queries": {profile: sorted(queries) for profile, queries in catalogue.items()}}))
"""


class EvidenceError(ValueError):
    """The evidence overview cannot be read; no check result is possible."""


def load_evidence(path=DEFAULT_EVIDENCE):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise EvidenceError(f"{path}: {error}") from None
    for key in ("platforms", "evidence", "matrix", "devices", "admin_unmeasured", "hosts", "clients"):
        if key not in data:
            raise EvidenceError(f"{path}: missing key {key!r}")
    for key in ("start", "end", "legend", "legend_terms", "intro", "columns", "rows", "notes", "verified_intro"):
        if key not in data["matrix"]:
            raise EvidenceError(f"{path}: missing key matrix.{key!r}")
    return data


def markers(text):
    return [char for char in text if char in MARKERS]


def lettered_range(letters):
    ordered = sorted(set(letters), key=LETTERED.index)
    if not ordered:
        return ""
    if len(ordered) == 1:
        return ordered[0]
    return f"{ordered[0]}–{ordered[-1]}"


def used_letters(data):
    return [m for row in data["matrix"]["rows"] for cell in row["cells"] for m in markers(cell["text"]) if m in LETTERED]


# ---------------------------------------------------------------- generation

def render_matrix(data):
    matrix = data["matrix"]
    titles = [column["title"] for column in matrix["columns"]]
    lines = ["| OS (profile) | Verified live on | " + " | ".join(titles) + " |",
             "|" + "---|" * (len(titles) + 2)]
    for row in matrix["rows"]:
        lines.append("| " + " | ".join([row["label"], row["verified_on"]] + [cell["text"] for cell in row["cells"]]) + " |")
    parts = [matrix["legend"], matrix["intro"], "\n".join(lines)] + [note["text"] for note in matrix["notes"]]
    if matrix.get("qualifications"):
        parts.append(render_qualifications(data))
    return "\n\n".join(parts)


def render_qualifications(data):
    evidence = {row["id"]: row for row in data["evidence"]}
    lines = ["**Operational qualifications**", "",
             "| Platform and firmware | Helper tool | NetOps source | Date | Evidence | Scope and limits |",
             "|---|---|---|---|---|---|"]
    for evidence_id in data["matrix"]["qualifications"]:
        row = evidence.get(evidence_id)
        if row is None:
            continue  # check_evidence reports dangling references.
        builds = ", ".join(data["platforms"].get(platform, {}).get("name", platform)
                           + (f" {build}" if build else "")
                           for platform, versions in row.get("build", {}).items() for build in versions)
        function = row.get("function") or {}
        tool = f"`{function.get('tool', '–')}`"
        if function.get("table"):
            tool += f" / `{function['table']}`"
        if function.get("queries"):
            tool += " (" + ", ".join(f"`{query}`" for query in function["queries"]) + ")"
        scope = (row.get("limits") or "–").replace("|", r"\|")
        cells = [builds, tool, f"`{row.get('commit', '–')}`", row.get("date", "–"), ", ".join(row.get("kind", ())), scope]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def render_verified_intro(data):
    return data["matrix"]["verified_intro"].replace("{letters}", lettered_range(used_letters(data)))


def render_helper_qualification(data):
    qualification = data["helper_qualification"]
    evidence = {row["id"]: row for row in data["evidence"]}
    lines = [f"### {qualification['heading']}", "",
             "| Helper tool | Device firmware | Date | Evidence | Result and limits |",
             "|---|---|---|---|---|"]
    for reference in qualification["evidence"]:
        row = evidence.get(reference)
        if row is None or not (row.get("function") or {}).get("tool") or not row.get("limits"):
            continue
        builds = ", ".join(f"{data['platforms'][platform]['name']} {build or '—'}"
                           for platform, versions in row["build"].items() for build in versions)
        lines.append("| " + " | ".join((f"`{row['function']['tool']}`", builds, row["date"],
                                        ", ".join(row["kind"]), row["limits"])) + " |")
    return "\n".join(lines)


def render_devices(data):
    lines = ["| Platform | Documented builds |", "|---|---|"]
    lines += [f"| {row['platform']} | {row['builds']} |" for row in data["devices"]["rows"]]
    return "\n".join(lines)


def _status(row, current):
    return "current release" if row["release"] == current else "historical"


def _date(row):
    return row["date"] + (" (changelog date)" if row.get("date_basis") == "changelog" else "")


def render_hosts(data, current):
    lines = [f"### {data['hosts']['heading']}", "", data["hosts"]["intro"], "",
             "| Status | Release | Date | Host OS | Architecture | Docker | Evidence | Scope and limits |",
             "|---|---|---|---|---|---|---|---|"]
    for row in sorted(data["hosts"]["rows"], key=lambda r: (_release_key(r["release"]), r["date"]), reverse=True):
        lines.append("| " + " | ".join([_status(row, current), row["release"], _date(row), row["os"], row["architecture"],
                                         row["docker"], row["evidence"], row.get("limits") or "–"]) + " |")
    lines += ["", "| Status | Release | Date | Client | Version | Client host | Architecture | Evidence | Result |",
              "|---|---|---|---|---|---|---|---|---|"]
    for row in sorted(data["clients"]["rows"], key=lambda r: (_release_key(r["release"]), r["date"]), reverse=True):
        lines.append("| " + " | ".join([_status(row, current), row["release"], _date(row), row["client"], row["version"],
                                         row["host"], row["architecture"], row["evidence"], row["result"]]) + " |")
    return "\n".join(lines)


def _release_key(release):
    return tuple(int(part) for part in release.split("."))


def current_release(root):
    match = re.search(r'__version__ = "([^"]+)"', (Path(root) / "src/netops/__init__.py").read_text(encoding="utf-8"))
    if not match:
        raise EvidenceError("src/netops/__init__.py: no __version__")
    return match[1]


def qualification_release(root, data):
    """Use the preceding patch release when it has evidence and the product version has none."""
    current = current_release(root)
    series, patch = current.rsplit(".", 1)
    previous = f"{series}.{int(patch) - 1}"
    versions = {row["release"] for group in ("hosts", "clients") for row in data[group]["rows"]}
    if current not in versions and previous in versions:
        return previous
    return current


# ---------------------------------------------------------------- document parts

def matrix_block(text, data):
    """The copy of the matrix in one document: from the legend paragraph to the end marker."""
    start = re.search(r"(?m)^" + re.escape(data["matrix"]["start"]), text)
    if not start:
        return None
    end = re.compile(r"(?m)^" + re.escape(data["matrix"]["end"])).search(text, start.start())
    if not end:
        return None
    return text[start.start():end.start()].rstrip("\n"), (start.start(), end.start())


def table_after_heading(text, heading):
    """First Markdown table after a heading, with its span."""
    head = re.search(r"(?m)^#+ " + re.escape(heading) + r"\s*$", text)
    if not head:
        return None
    table = re.compile(r"(?m)^\|.*\|\n(?:\|.*\|(?:\n|$))+").search(text, head.end())
    following = re.compile(r"(?m)^#{1,6} ").search(text, head.end())
    if not table or (following and following.start() < table.start()):
        return None
    return table[0].rstrip("\n"), (table.start(), table.start() + len(table[0].rstrip("\n")))


def section(text, heading_prefix):
    head = re.search(r"(?m)^(#+) " + re.escape(heading_prefix) + r".*$", text)
    if not head:
        return None
    level = len(head[1])
    following = re.compile(r"(?m)^#{1,%d} " % level).search(text, head.end())
    end = following.start() if following else len(text)
    return text[head.start():end], (head.start(), end)


def paragraph_starting(text, prefix):
    match = re.search(r"(?m)^" + re.escape(prefix) + r".*$", text)
    return (match[0], match.span()) if match else None


def _splice(text, span, new):
    return text[:span[0]] + new + text[span[1]:]


def render_documents(root, data):
    """README and verified-support with the generated parts; the files of `root` stay unchanged."""
    root = Path(root)
    current = current_release(root)
    readme = (root / README).read_text(encoding="utf-8")
    verified = (root / VERIFIED).read_text(encoding="utf-8")
    block = render_matrix(data)
    for name in ("readme", "verified"):
        text = readme if name == "readme" else verified
        found = matrix_block(text, data)
        if found:
            text = _splice(text, found[1], block + "\n\n")
        if name == "readme":
            readme = text
        else:
            verified = text
    devices = table_after_heading(readme, data["devices"]["heading"])
    if devices:
        readme = _splice(readme, devices[1], render_devices(data))
    intro = paragraph_starting(verified, data["matrix"]["verified_intro"].split("{letters}")[0][:40])
    if intro:
        verified = _splice(verified, intro[1], render_verified_intro(data))
    if qualification := data.get("helper_qualification"):
        existing = section(verified, qualification["heading"])
        if existing:
            verified = _splice(verified, existing[1], render_helper_qualification(data) + "\n\n")
    hosts = render_hosts(data, current)
    existing = section(verified, data["hosts"]["heading"])
    if existing:
        verified = _splice(verified, existing[1], hosts + "\n\n")
    else:
        anchor = re.search(r"(?m)^## " + re.escape(data["hosts"]["insert_before"]), verified)
        if anchor:
            verified = verified[:anchor.start()] + hosts + "\n\n" + verified[anchor.start():]
    return {README: readme, VERIFIED: verified}


# ---------------------------------------------------------------- registry

def tool_names(root):
    names = set()
    for path, variable in (("components/netops-helper/src/netops_helper/proxy.py", "TOOL_ARGUMENT_SCHEMAS"),
                           ("components/netops-auditor/src/netops_auditor/mcp_server.py", "TOOL_NAMES"),
                           ("components/netops-admin/src/netops_admin/mcp_server.py", "TOOL_NAMES")):
        for node in ast.parse((Path(root) / path).read_text(encoding="utf-8")).body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if any(getattr(target, "id", None) == variable for target in targets):
                    value = node.value
                    keys = value.keys if isinstance(value, ast.Dict) else getattr(value, "elts", [])
                    names |= {key.value for key in keys if isinstance(key, ast.Constant)}
    return names


def helper_registry(root, python=None):
    result = subprocess.run([python or sys.executable, "-I", "-B", "-c", REGISTRY_PROBE, str(Path(root).resolve())],
                            capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise EvidenceError("Helper registry unreadable: " + (result.stderr.strip().splitlines() or ["no output"])[-1])
    return json.loads(result.stdout)


def admin_profiles(root):
    profiles = {}
    for path in sorted((Path(root) / "components/netops-admin/src/netops_admin/profiles").glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        profiles[(data["platform"], data["table"])] = data
    return profiles


# ---------------------------------------------------------------- check

class Findings(list):
    def add(self, category, message):
        self.append((category, message))


def _lab_identifier_types():
    sys.path.insert(0, str(HERE))
    try:
        import check_source
    finally:
        sys.path.remove(str(HERE))
    return check_source.lab_identifier_types


def build_pairs(builds):
    if not isinstance(builds, dict) or any(
        not isinstance(versions, list) or not versions
        or any(build is not None and not isinstance(build, str) for build in versions)
        for versions in builds.values()
    ):
        return set()
    return {(platform, build) for platform, versions in builds.items() for build in versions}


def check_cell_evidence(row, column, cell, rows, where, findings):
    expected_builds = build_pairs(cell.get("builds", row.get("builds")))
    registry = cell.get("registry", row["registry"])
    build_scope, kinds = set(), set()
    for rid in cell.get("evidence", ()):
        evidence = rows.get(rid)
        if evidence is None:
            findings.add("evidence", f"{where}: unknown evidence row {rid}")
            continue
        function = evidence.get("function") or {}
        profile = function.get("profile")
        if function.get("managed_switch"):
            profile = f"{profile}:managed_switch"
        if (profile, function.get("tool"), function.get("table")) != (registry, column["tool"], column.get("table")):
            findings.add("evidence", f"{where}: evidence row {rid} does not match the cell function")
        builds = build_pairs(evidence.get("build"))
        if not builds or builds - expected_builds:
            findings.add("evidence", f"{where}: evidence row {rid} does not match the cell platform/build scope")
        build_scope.update(builds)
        kinds.update(evidence.get("kind") or ())
    if cell.get("evidence") and build_scope != expected_builds:
        findings.add("evidence", f"{where}: referenced evidence does not cover exactly the cell platform/build scope")
    if cell.get("evidence") and kinds != set(cell["kind"]):
        findings.add("evidence", f"{where}: kind {cell['kind']} differs from referenced evidence kinds")


def check_evidence(data, findings, evidence_text=None):
    platforms = data["platforms"]
    rows = {}
    for row in data["evidence"]:
        rid = row.get("id")
        where = f"evidence {rid}"
        if not rid or rid in rows:
            findings.add("evidence", f"{where}: missing or duplicate id")
            continue
        rows[rid] = row
        for key in ("platforms", "build", "function", "kind", "date", "release", "commit", "limits"):
            if key not in row:
                findings.add("evidence", f"{where}: missing field {key}")
        builds = build_pairs(row.get("build"))
        if (not builds or {platform for platform, _ in builds} != set(row.get("platforms") or ()) or
                any(platform not in platforms or (build is not None and build not in platforms[platform]["builds"])
                    for platform, build in builds)):
            findings.add("evidence", f"{where}: invalid platform/build scope")
        if not row.get("kind") or any(kind not in KINDS for kind in row.get("kind", ())):
            findings.add("evidence", f"{where}: kind must be one or more of {KINDS}")
        dates = str(row.get("date", "")).split("/")
        if not all(DATE.match(d) for d in dates) or dates != sorted(dates):
            findings.add("evidence", f"{where}: date must be YYYY-MM-DD or an interval FIRST/LAST")
        release = str(row.get("release", ""))
        if not RELEASE.match(release):
            findings.add("evidence", f"{where}: release must be 1.0.N")
        commit = row.get("commit")
        if commit is not None and not COMMIT.match(str(commit)):
            findings.add("evidence", f"{where}: commit must be null or a hexadecimal commit")
        if commit is None and RELEASE.match(release) and _release_key(release) >= (1, 0, 14):
            findings.add("evidence", f"{where}: evidence from 1.0.14 on needs its commit")
        function = row.get("function") or {}
        if not ({"tool", "profile", "admin_profile"} & set(function)):
            findings.add("evidence", f"{where}: function needs a tool or an Admin profile")
    referenced = set()
    for row in data["matrix"]["rows"]:
        if len(row["cells"]) != len(data["matrix"]["columns"]):
            findings.add("evidence", f"matrix row {row['key']}: {len(row['cells'])} cells for {len(data['matrix']['columns'])} columns")
        for column, cell in zip(data["matrix"]["columns"], row["cells"]):
            where = f"cell {row['key']}/{column['title']}"
            referenced.update(cell.get("evidence", ()))
            kind = cell.get("kind")
            if not kind:
                findings.add("evidence", f"{where}: no evidence kind")
                continue
            symbol = cell["text"].rstrip(MARKERS)
            if kind == ["none"]:
                if cell.get("evidence"):
                    findings.add("evidence", f"{where}: kind none with evidence rows")
                if not symbol.startswith("–"):
                    findings.add("evidence", f"{where}: kind none needs the cell text –")
                continue
            if not cell.get("evidence"):
                findings.add("evidence", f"{where}: no evidence row")
            check_cell_evidence(row, column, cell, rows, where, findings)
            if symbol.startswith("✓") and "live" not in kind:
                findings.add("evidence", f"{where}: ✓ needs live evidence")
            if symbol.startswith("docs") and kind != ["unit"]:
                findings.add("evidence", f"{where}: docs needs unit evidence only")
            if symbol.startswith("replay") and "replay" not in kind:
                findings.add("evidence", f"{where}: replay needs replay evidence")
            if symbol.startswith("–"):
                findings.add("evidence", f"{where}: – with evidence")
    qualifications = data["matrix"].get("qualifications", ())
    for rid in qualifications:
        if rid not in rows:
            findings.add("evidence", f"operational qualification: unknown evidence row {rid}")
            continue
        if rid in referenced:
            findings.add("evidence", f"operational qualification: duplicate reference to {rid}")
        row = rows[rid]
        if not ((row.get("function") or {}).get("tool") and row.get("limits") and row.get("commit")):
            findings.add("evidence", f"operational qualification {rid}: tool, commit and limits are required")
        referenced.add(rid)
    if qualification := data.get("helper_qualification"):
        for rid in qualification["evidence"]:
            if rid in referenced:
                findings.add("evidence", f"Helper qualification: repeated evidence row {rid}")
            elif rid not in rows or not (rows[rid].get("function") or {}).get("tool") or not rows[rid].get("limits"):
                findings.add("evidence", f"Helper qualification: invalid evidence row {rid}")
            referenced.add(rid)
    for number, note in enumerate(data["matrix"]["notes"], 1):
        for rid in note.get("evidence", ()):
            if rid not in rows:
                findings.add("evidence", f"matrix note {number}: unknown evidence row {rid}")
            referenced.add(rid)
    for rid, row in rows.items():
        function = row.get("function") or {}
        independent_tool = function.get("tool") in TOOLS_WITHOUT_MATRIX_COLUMNS and "table" not in function
        if rid not in referenced and not independent_tool:
            findings.add("evidence", f"evidence {rid}: not referenced by a matrix cell or note")
    for collection in ("hosts", "clients"):
        for number, row in enumerate(data[collection]["rows"], 1):
            where = f"{collection} row {number}"
            if not DATE.match(str(row.get("date", ""))) or row.get("date_basis") not in DATE_BASIS:
                findings.add(collection, f"{where}: date YYYY-MM-DD and date_basis {DATE_BASIS} required")
            if not RELEASE.match(str(row.get("release", ""))):
                findings.add(collection, f"{where}: release must be 1.0.N")
            if not row.get("evidence") or not row.get("architecture"):
                findings.add(collection, f"{where}: evidence kind and architecture required")
            if collection == "hosts" and row.get("docker") not in HOST_DOCKER:
                findings.add(collection, f"{where}: docker must be one of {HOST_DOCKER}")
    if evidence_text is not None:
        lab_types = _lab_identifier_types()
        for number, line in enumerate(evidence_text.splitlines(), 1):
            found = [kind for kind in lab_types(line) if kind]
            if found:
                findings.add("evidence", f"support-evidence.json:{number}: lab identifier ({', '.join(sorted(set(found)))})")


def check_legend(data, findings):
    defined = {m for note in data["matrix"]["notes"] for m in note.get("defines", ())}
    used = {m for row in data["matrix"]["rows"] for cell in row["cells"] + [{"text": row["verified_on"]}]
            for m in markers(cell["text"])}
    for marker in sorted(used - defined, key=MARKERS.index):
        findings.add("legend", f"marker {marker} is used in the matrix but no note defines it")
    for note in data["matrix"]["notes"]:
        for marker in note.get("defines", ()):
            if not re.search(r"(?:^|\s)" + marker + " ", note["text"]):
                findings.add("legend", f"note for {marker} does not start a definition with it")
    legend = data["matrix"]["legend"]
    for term in data["matrix"]["legend_terms"]:
        if f"**{term}**" not in legend:
            findings.add("legend", f"legend does not define **{term}**")
    cells = [cell["text"] for row in data["matrix"]["rows"] for cell in row["cells"]]
    for term in LEGEND_VOCABULARY:
        if term not in data["matrix"]["legend_terms"] and any(re.search(r"(?<![\w-])" + re.escape(term) + r"(?![\w-])", text)
                                                               for text in cells):
            findings.add("legend", f"cells use {term!r}, which the legend terms do not include")


def check_naming(data, texts, findings):
    for pid, platform in data["platforms"].items():
        for alias in platform.get("aliases", ()):
            pattern = re.compile(r"(?<![\w-])" + re.escape(alias) + r"(?![\w-])")
            for where, text in texts:
                if text is not None and pattern.search(text):
                    findings.add("naming", f"{where}: {alias!r} instead of the catalogue name {platform['name']!r}")


def check_copies(root, data, findings):
    root = Path(root)
    readme = (root / README).read_text(encoding="utf-8")
    verified = (root / VERIFIED).read_text(encoding="utf-8")
    block = render_matrix(data)
    copies = {}
    for name, text in ((README, readme), (VERIFIED, verified)):
        found = matrix_block(text, data)
        copies[name] = found[0] if found else None
        if not found:
            findings.add("copy", f"{name}: matrix block not found")
        elif found[0] != block:
            findings.add("copy", f"{name}: matrix differs from the evidence overview ({_first_difference(found[0], block)})")
    if copies[README] is not None and copies[VERIFIED] is not None and copies[README] != copies[VERIFIED]:
        findings.add("copy", f"{README} and {VERIFIED}: the two matrix copies differ ({_first_difference(copies[README], copies[VERIFIED])})")
    for name, copy in copies.items():
        if copy is not None:
            letters = [m for m in copy if m in LETTERED]
            for marker in sorted(set(letters), key=LETTERED.index):
                if not re.search(r"(?m)^" + marker + " ", copy):
                    findings.add("legend", f"{name}: lettered marker {marker} has no note")
    prefix = data["matrix"]["verified_intro"].split("{letters}")[0][:40]
    intro = paragraph_starting(verified, prefix)
    if not intro:
        findings.add("copy", f"{VERIFIED}: matrix introduction not found")
    else:
        stated = re.findall("[" + LETTERED + "](?:–[" + LETTERED + "])?", intro[0])
        covered = set()
        for item in stated:
            first, last = item[0], item[-1]
            covered |= set(LETTERED[LETTERED.index(first):LETTERED.index(last) + 1])
        missing = sorted(set(used_letters(data)) - covered, key=LETTERED.index)
        if missing:
            findings.add("legend", f"{VERIFIED}: the introduction names the lettered notes {', '.join(stated) or 'none'}; not covered: {''.join(missing)}")
        if intro[0] != render_verified_intro(data):
            findings.add("copy", f"{VERIFIED}: matrix introduction differs from the evidence overview")
    if qualification := data.get("helper_qualification"):
        existing = section(verified, qualification["heading"])
        if not existing or existing[0].rstrip("\n") != render_helper_qualification(data):
            findings.add("copy", f"{VERIFIED}: Helper qualification differs from the evidence overview")
    devices = table_after_heading(readme, data["devices"]["heading"])
    if not devices:
        findings.add("copy", f"{README}: table under '{data['devices']['heading']}' not found")
    elif devices[0] != render_devices(data):
        findings.add("copy", f"{README}: device table differs from the evidence overview ({_first_difference(devices[0], render_devices(data))})")
    check_naming(data, [(f"{README} matrix", copies[README]), (f"{VERIFIED} matrix", copies[VERIFIED]),
                        (f"{README} device table", devices[0] if devices else None)], findings)
    current = qualification_release(root, data)
    hosts = section(verified, data["hosts"]["heading"])
    if not hosts:
        findings.add("hosts", f"{VERIFIED}: section '{data['hosts']['heading']}' (hosts and clients by release) not found")
    elif hosts[0].rstrip("\n") != render_hosts(data, current_release(root)):
        findings.add("hosts", f"{VERIFIED}: host and client tables differ from the evidence overview ({_first_difference(hosts[0].rstrip(chr(10)), render_hosts(data, current_release(root)))})")
    if not any(row["release"] == current for row in data["hosts"]["rows"]):
        findings.add("hosts", f"the overview has no host qualification for {current}")
    check_clients(readme, data["clients"], current, findings)


def check_clients(readme, clients, current, findings):
    heading = clients["readme_heading"]
    found = section(readme, heading)
    readme_section = re.sub(r"[*`]", "", found[0]) if found else ""
    release_pattern = re.compile(r"\bNetOps (1\.0\.[0-9]+)(?!\w|\.[0-9])")
    acceptance = "\n".join(
        line for paragraph in re.split(r"\n[ \t]*\n", readme_section)
        if current in release_pattern.findall(paragraph)
        for line in paragraph.splitlines()
        if not (set(release_pattern.findall(line)) - {current})
    )
    for client in ("Codex CLI", "Claude Code"):
        versions = {row["version"] for row in clients["rows"]
                    if row["release"] == current and row["client"] == client}
        if len(versions) != 1:
            findings.add("hosts", f"the overview needs one version of {client} for {current}")
            continue
        recorded = set(re.findall(rf"\b{re.escape(client)}\s+v?([0-9]+(?:\.[0-9]+)+)(?!\w|\.[0-9])", acceptance))
        version = next(iter(versions))
        if recorded != versions:
            findings.add("hosts", f"{README}: '{heading}' does not name {client} {version} for {current}")


def _first_difference(left, right):
    a, b = left.splitlines(), right.splitlines()
    for number, (x, y) in enumerate(zip(a, b), 1):
        if x != y:
            column = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
            return f"block line {number}: {x[max(0, column - 20):column + 40]!r} vs {y[max(0, column - 20):column + 40]!r}"
    return f"{len(a)} vs {len(b)} lines"


def check_registry(root, data, findings, python=None):
    try:
        registry = helper_registry(root, python)
    except (EvidenceError, OSError, ValueError, subprocess.SubprocessError) as error:
        findings.add("registry", str(error))
        return
    tools = tool_names(root)
    tables = registry["tables"]
    for row in data["matrix"]["rows"]:
        for column, cell in zip(data["matrix"]["columns"], row["cells"]):
            where = f"cell {row['key']}/{column['title']}"
            if column["tool"] not in tools:
                findings.add("registry", f"{where}: tool {column['tool']} is not registered")
            if "table" not in column or not cell.get("kind"):
                continue
            key = cell.get("registry", row["registry"])
            names = cell.get("tables", [column["table"]])
            if key not in tables:
                findings.add("registry", f"{where}: profile {key} has no table registry")
                continue
            registered = [name in tables[key] for name in names]
            if cell["kind"] == ["none"]:
                if any(registered):
                    findings.add("registry", f"{where}: marked as not provided, but {key} registers {', '.join(n for n, r in zip(names, registered) if r)}")
                continue
            if not all(registered):
                findings.add("registry", f"{where}: {key} does not register {', '.join(n for n, r in zip(names, registered) if not r)}")
            profile = key.split(":", 1)[0]
            for name in names:
                for query in tables[key].get(name, ()):
                    if query not in registry["queries"].get(profile, ()):
                        findings.add("registry", f"{where}: table {name} binds query {query} missing from the {profile} catalogue")
    profiles = admin_profiles(root)
    for row in data["evidence"]:
        function = row.get("function") or {}
        where = f"evidence {row.get('id')}"
        if "tool" in function and function["tool"] not in tools:
            findings.add("registry", f"{where}: tool {function['tool']} is not registered")
        if "table" in function:
            key = function.get("profile", "") + (":managed_switch" if function.get("managed_switch") else "")
            if function["table"] not in tables.get(key, ()):
                findings.add("registry", f"{where}: {key} does not register table {function['table']}")
        for query in function.get("queries", ()):
            if query not in registry["queries"].get(function.get("profile"), ()):
                findings.add("registry", f"{where}: query {query} is not in the {function.get('profile')} catalogue")
        if "admin_profile" in function and tuple(function["admin_profile"]) not in profiles:
            findings.add("registry", f"{where}: Admin profile {function['admin_profile']} does not exist")


def check_admin(root, data, findings):
    profiles = admin_profiles(root)
    registry = {key for key, profile in profiles.items() if profile.get("measured", True) is False}
    verified = (Path(root) / VERIFIED).read_text(encoding="utf-8")
    spec = data["admin_unmeasured"]
    found = section(verified, spec["heading_prefix"])
    if not found:
        findings.add("admin", f"{VERIFIED}: section '{spec['heading_prefix']}' not found")
        return
    documented = set()
    lines = found[0].splitlines()
    first = next((number for number, line in enumerate(lines) if line.startswith("- ")), len(lines))
    # Only the first list of the section names the profiles; later lists describe measurements.
    for line in lines[first:]:
        if not line.startswith("- "):
            break
        group = next((g for g in spec["groups"] if line[2:].startswith(g["label"])), None)
        if not group:
            findings.add("admin", f"{VERIFIED}: unknown platform in the list of profiles awaiting verification: {line[2:40]!r}")
            continue
        listed = line.split("):", 1)[-1] if "):" in line else line
        for table in re.findall(r"`([a-z0-9_-]+(?:[ /][a-z0-9_-]+)*)`", listed):
            documented |= {(platform, table) for platform in group["platforms"]}
    for platform, table in sorted(registry - documented):
        findings.add("admin", f"profile {platform}-{table} has measured false, but {VERIFIED} does not list it")
    for platform, table in sorted(documented - registry):
        findings.add("admin", f"{VERIFIED} lists {platform} {table}, but the profile is "
                     + ("not measured false" if (platform, table) in profiles else "not registered"))
    evidence_fields = {"platform", "version", "date", "operations"}
    lab_evidence_fields = evidence_fields | {"change_id", "device", "plan_sha256", "lab"}
    for key, profile in sorted(profiles.items()):
        evidence = profile.get("measured_evidence")
        if profile.get("measured") is not True:
            if "measured_evidence" in profile:
                findings.add("admin", f"profile {key[0]}-{key[1]}: measured_evidence without measured true")
            continue
        # The Admin loader checks values against the profile firmware and the live operations.
        if (not isinstance(evidence, list) or not evidence or any(
                not isinstance(item, dict) or set(item) not in (evidence_fields, lab_evidence_fields)
                for item in evidence)):
            findings.add("admin", f"profile {key[0]}-{key[1]}: measured_evidence needs a nonempty list of records "
                          "with platform, version, date and operations, plus complete provenance for lab records")


def implicit_measured(root):
    return sorted(f"{p}-{t}" for (p, t), profile in admin_profiles(root).items() if "measured" not in profile)


def run_check(root, evidence_path=DEFAULT_EVIDENCE, python=None):
    data = load_evidence(evidence_path)
    findings = Findings()
    check_evidence(data, findings, Path(evidence_path).read_text(encoding="utf-8"))
    check_legend(data, findings)
    check_copies(root, data, findings)
    check_registry(root, data, findings, python)
    check_admin(root, data, findings)
    return data, findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=str(HERE.parent), help="repository tree to check (default: this tree)")
    parser.add_argument("--evidence", default=str(DEFAULT_EVIDENCE), help="evidence overview (JSON)")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true", help="compare the documents and the code with the overview")
    action.add_argument("--generate", choices=("matrix", "devices", "hosts", "verified-intro", "all", "docs"))
    parser.add_argument("--enforce", action="store_true", help="with --check: exit 1 on any finding (from the freeze on)")
    parser.add_argument("--output", help="file (or directory for --generate docs) instead of standard output")
    args = parser.parse_args(argv)
    try:
        if args.check:
            data, findings = run_check(args.root, args.evidence)
            for category, message in findings:
                print(f"MISMATCH {category}: {message}")
            implicit = implicit_measured(args.root)
            if implicit:
                print(f"INFO admin: {len(implicit)} profiles carry no explicit measured field (implicit true)")
            mode = "enforce" if args.enforce else "report"
            print(f"support_matrix: {len(findings)} finding(s), {len(data['evidence'])} evidence rows, mode {mode}")
            return 1 if findings and args.enforce else 0
        data = load_evidence(args.evidence)
        if args.generate == "docs":
            if not args.output:
                parser.error("--generate docs needs --output DIR")
            for name, text in render_documents(args.root, data).items():
                target = Path(args.output) / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
            return 0
        current = current_release(args.root)
        parts = {"matrix": render_matrix(data), "devices": render_devices(data),
                 "hosts": render_hosts(data, current), "verified-intro": render_verified_intro(data)}
        text = "\n\n".join(parts.values()) if args.generate == "all" else parts[args.generate]
        if args.output:
            Path(args.output).write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
        return 0
    except EvidenceError as error:
        print(f"support_matrix: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
