#!/usr/bin/env python3
"""Generate and check the support matrix from one evidence overview.

`release/support-evidence.json` is the single source of the support matrix. One row of its
`evidence` list records the platform, build, function (Helper tool, table, catalogue query or
Admin profile), commit, kind of evidence (live, replay or unit), date, release and limits of one
result. The matrix rows reference these rows cell by cell, and the same file carries the
README platform summary and the host and client qualification by release.

  support_matrix.py --check              report every difference; exit 0 (report mode, before freeze)
  support_matrix.py --check --enforce    the same; exit 1 on any finding (from the freeze on)
  support_matrix.py --check-live-roles --release 1.0.N
                                         exit 1 unless every shown role has live evidence recorded with that
                                         release on every listed build (except LIVE_ROLE_EXCEPTIONS); a
                                         live_role_scope of the release in the overview limits this to its
                                         builds, the others need live evidence of its baseline release or later
  support_matrix.py --generate PART      print a generated part: matrix, summary, roles, hosts,
                                         verified-intro or all
  support_matrix.py --generate docs --output DIR
                                         write README.md and docs/verified-support.md with the
                                         generated parts into DIR (the tree itself is not changed)

The check compares the README summary, the role table in docs/verified-support.md (the same table
byte for byte, followed there by the evidence of every role per tested build) and the matrix in
docs/verified-support.md with their generated sections, requires an evidence kind for every cell and operational qualification, a definition for every note marker
and a legend range covering every lettered marker, the canonical platform names, the
registration of every table, tool, query and profile in the code, the list of Admin profiles
awaiting live verification against the profile registry, the host and client tables, and the
roles (Helper, Auditor, Admin) of every platform against the evidence of each listed build and the
Auditor and Admin platform registries of the code.

The role cells are generated from the evidence: ✓ means live evidence of the role on every current build
(a record of kind live whose build map names exactly that platform and build; a null build, replay and unit
records never give ✓), – means that NetOps has no such role, and otherwise the cell reads not verified live
with a note naming the builds without live evidence. The tested
firmware of a row is structured (label, shown version, platform builds), so a shown version must be
part of the recorded build, and every catalogued platform is either in exactly one row or listed in
`devices.unlisted` with its reason. Firmware items marked `historical` must consist of exact live role
exception pairs. Their evidence remains in the per-build table and the summary links to it.
A listed build needs live or replay evidence unless its item names the
release of the live role matrix that will record it (`awaiting_live`: "1.0.N"); --check-live-roles requires it.
A row may mark a shown role as awaiting the live matrix of a release (`awaiting_live`: {role: "1.0.N"}); its note
says so, and the live role release check still requires that live evidence.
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
SUMMARY_HEADING = "Supported platforms"
CLIENTS = ("Codex CLI", "Claude Code")
# The roles of the README platform summary, in column order. Helper reads every listed platform; the Auditor and
# Admin columns are checked against the platform registries of the code.
ROLES = ("Helper", "Auditor", "Admin")
# The role table appears in the README summary and, byte for byte, in this section of the support guide.
ROLE_HEADING = "Roles by platform"
ROLE_EVIDENCE_HEADING = "Role evidence by build"
ROLE_INSERT_BEFORE = "Helper qualification"
# The evidence a role has on one listed build, strongest first; None means that nothing is recorded.
ROLE_STATUS = ("live", "live-unrecorded", "replay", None)
# The note of a role cell names the current builds without live evidence of the role, grouped by what is recorded.
ROLE_PHRASES = {"live-unrecorded": "live without a recorded build on", "replay": "replay only on",
                None: "no recorded evidence on"}
ROLE_STATUS_NAMES = {"live": "live", "live-unrecorded": "live, build not recorded", "replay": "replay", None: "none"}
ROLE_NOT_LIVE = "not verified live"
# The note of a role that a row marks with `awaiting_live` (role -> release whose live matrix will verify it).
ROLE_AWAITING = "awaiting the live matrix of NetOps %s"
ROLE_LEGEND = ("The Tested firmware column lists current builds. ✓ means that the role was tested live on every "
               "current build, not necessarily with the current NetOps release: the role evidence by build in the "
               "support guide names the NetOps release of each record. Its note, if any, gives the scope of the live tests. *not verified live* means that "
               "NetOps provides the role, but at least one current build has no live evidence of it. The note names "
               "these builds and shows the available evidence as *live without a recorded build on* (the role ran "
               "against that model and the build was not recorded), *replay only on* (automated "
               "tests replay outputs captured from that build) or *no recorded evidence on*. – means that NetOps has no "
               "such role for the platform.")
SUPERSCRIPT = str.maketrans("0123456789", "⁰¹²³⁴⁵⁶⁷⁸⁹")
# What an alternative notation of an excepted build adds to it: a numeric build id (4.36.1F-48405728.4361F),
# never a patch name (33.7.1.6-patch1-11 is another build than 33.7.1.6).
ALTERNATIVE_SUFFIX = re.compile(r"[-.+][0-9][0-9A-Za-z.]*")
# The live role release check (--check-live-roles) reuses recorded evidence for these platform/build pairs
# without requiring a fresh live run. FortiOS 7.6.9 and 8.0.3 and FortiSwitchOS 8.0.2 replaced the corresponding
# Fortinet builds in the lab.
LIVE_ROLE_EXCEPTIONS = (("x440-g2", "33.7.1.6"), ("fortigate-60f", "7.6.8 build3744"),
                        ("fortigate-80f", "8.0.2 build0251"), ("fortiswitch-224e-poe", "8.0.1 build0069"))
# Historical records whose product version was not recorded, compared as the whole build string (system and version):
# 13.7 is the Debian version of that Proxmox VE host, so it is evidence of no Proxmox VE version.
UNRECORDED_VERSION_BUILDS = ("proxmox-ve 13.7",)
# Tool names of the Auditor server (TOOL_NAMES and its delegated collection tool): their evidence counts for Auditor.
AUDITOR_TOOLS = frozenset(("audit_collect", "audit_status", "list_rules", "rule_detail", "list_findings",
                           "finding_detail", "compare", "schema_report", "findings_summary"))
ADMIN_PROFILES = "components/netops-admin/src/netops_admin/profiles.py"
CISCO_AREQ = "components/netops-core/src/netops_core/plugins/cs/plan/areq.py"
CISCO_PLATFORM_DICTS = {"profiles__PLATFORM_NAMES", "profiles__NXOS_NAME"}
# The Auditor derives its platforms and their inventory aliases from the Core manifest, so no literal dictionary
# names them. A child interpreter reads the registry of the tree under check.
AUDITOR_PROBE = r"""
import json, sys
root = sys.argv[1]
for part in ("src", "components/netops-core/src", "components/netops-auditor/src"):
    sys.path.insert(0, root + "/" + part)
from netops_auditor.platforms import PLATFORMS
print(json.dumps({key: list(platform.aliases) for key, platform in PLATFORMS.items()}))
"""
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

# Read the same sources as load_profiles, including the native plugin's profile operations.
ADMIN_PROBE = r"""
import json, sys
root = sys.argv[1]
for part in ("src", "components/netops-core/src", "components/netops-admin/src"):
    sys.path.insert(0, root + "/" + part)
from netops_admin import plugin_host, profiles
print(json.dumps([plugin_host.native("profile:" + table, platform) if platform else
                  json.loads(entry.read_text(encoding="utf-8"))
                  for _, platform, table, entry in profiles.profile_sources()]))
"""

# The child interpreter (--python) must support the tree's Helper proxy, Core and plugins.
# Running the probe separately keeps their imports isolated when checking two trees.
REGISTRY_PROBE = r"""
import json, sys
root = sys.argv[1]
for part in ("src", "components/netops-core/src", "components/netops-helper/src"):
    sys.path.insert(0, root + "/" + part)
from netops_helper import plugin_host, proxy, tables
from netops_helper.query_catalog import READ_QUERIES
native = plugin_host.read_catalogue()
bindings = {profile: dict(bound) for profile, bound in tables.BINDINGS.items()}
bindings["fortinet"].update(native.family.QUERIES)
bindings["fortinet:managed_switch"] = native.managed_tables
table_queries = {profile: {table: [query] if query else [] for table, query in bound.items()}
                 for profile, bound in bindings.items()}
for table, family in tables.EXOS_ROUTING_QUERIES:
    if query := tables.exos_routing_query(table, family):
        table_queries["exos"].setdefault(table, []).append(query)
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
print(json.dumps({"tables": table_queries, "tools": sorted(proxy.TOOL_ARGUMENT_SCHEMAS),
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
    for key in ("rows", "unlisted"):
        if key not in data["devices"]:
            raise EvidenceError(f"{path}: missing key devices.{key!r}")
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


def render_readme_summary(data, current):
    hosts = {}
    for row in data["hosts"]["rows"]:
        if row["release"] == current:
            hosts.setdefault(row["os"], set()).add(row["architecture"])
    qualified_hosts = " · ".join(f"{os} ({', '.join(sorted(arches))})" for os, arches in hosts.items())
    qualified_clients = " and ".join(
        f"{client} {version}"
        for client in CLIENTS
        for version in sorted({row["version"] for row in data["clients"]["rows"]
                               if row["release"] == current and row["client"] == client})
    )
    lines = [f"## {SUMMARY_HEADING}", "",
             f"**Host qualification for NetOps {current}.** {qualified_hosts}." if hosts
             else f"**Host qualification for NetOps {current}.** See the evidence below.", "",
             '<a name="tested-mcp-clients"></a>', "",
             f"**Tested MCP clients.** {qualified_clients}." if qualified_clients else "**MCP clients.** See the evidence below.", "",
             render_role_table(data), ""]
    if historical := render_historical_firmware(data, "docs/verified-support.md"):
        lines += [historical, ""]
    lines += ["[Roles and evidence by build](docs/verified-support.md#roles-by-platform) · "
             "[Details per function, dated evidence and limits](docs/verified-support.md)."]
    return "\n".join(lines)


def role_cells(data):
    """[(row, [cell per role])] and the notes of the role table, numbered in table order."""
    found = role_evidence(data)
    rows, notes = [], []
    for row in data["devices"]["rows"]:
        cells = []
        for role in ROLES:
            cell, note = role_cell(row, role, found)
            if note:
                notes.append(f"{row['platform']} {role}: {note}.")
                cell += str(len(notes)).translate(SUPERSCRIPT)
            cells.append(cell)
        rows.append((row, cells))
    return rows, notes


def render_role_table(data):
    """The role table, its notes and its legend: the same bytes in the README summary and in the support guide."""
    rows, notes = role_cells(data)
    lines = ["| Platform | " + " | ".join(ROLES) + " | Tested firmware |",
             "|---" * (len(ROLES) + 2) + "|"]
    for row, cells in rows:
        lines.append("| " + " | ".join([row["platform"]] + cells + [firmware_text(row)]) + " |")
    marked = [str(number).translate(SUPERSCRIPT) + " " + note for number, note in enumerate(notes, 1)]
    scope = render_live_scope(data)
    return "\n\n".join(["\n".join(lines)] + marked + [ROLE_LEGEND] + ([scope] if scope else []))


def render_live_scope(data):
    """The sentence on the scope of the live role matrix of the newest release with a live_role_scope, else ""."""
    scopes = {release: scope for release, scope in (data.get("live_role_scope") or {}).items()
              if RELEASE.match(str(release)) and isinstance(scope, dict)}
    if not scopes:
        return ""
    release = max(scopes, key=_release_key)
    scope = scopes[release]
    pairs = build_pairs(scope.get("builds"))
    groups = []
    for row in data["devices"]["rows"]:
        names = [name for item in current_firmware(row) if isinstance(item, dict)
                 for name in scope_firmware_names(data, item, pairs)]
        if names:
            groups.append(f"{row['platform']} ({', '.join(names)})")
    return (f"For NetOps {release}, the roles whose behaviour changed in {release} ({scope.get('changed')}) were "
            f"tested live again on these builds: {'; '.join(groups)}. On the other current builds the newest live "
            f"evidence is from NetOps {scope.get('baseline_release')}.")


def scope_firmware_names(data, item, pairs):
    """The names of the platform builds of a listed item inside a live role scope: the item name when the scope
    names every platform of the item, else each platform of the intersection with its scope builds."""
    inside = build_pairs(item.get("builds")) & pairs
    platforms = [platform for platform in item.get("builds") or {} if any(p == platform for p, _ in inside)]
    if not platforms:
        return []
    if len(platforms) == len(item.get("builds") or {}):
        return [firmware_name(item)]
    return [f"{data['platforms'].get(platform, {}).get('name', platform)} "
            f"{', '.join(build for build in item['builds'][platform] if (platform, build) in inside)}"
            for platform in platforms]


def render_historical_firmware(data, link):
    """List the historical builds below the summary with a link to their per-build evidence."""
    names = list(dict.fromkeys(firmware_name(item) for row in data["devices"]["rows"]
                               for item in row.get("firmware") or () if is_historical_firmware(item)))
    if not names:
        return ""
    shown = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    return f"Historical evidence on {shown} is listed in [Role evidence by build]({link}#role-evidence-by-build)."


def build_status(item):
    if isinstance(item, dict) and item.get("previously_verified"):
        return f"previously verified with {item['previously_verified']}"
    return "historical" if is_historical_firmware(item) else "current"


def render_role_section(data):
    """The role section of the support guide: the README role table and the evidence of each role per listed build."""
    found = role_evidence(data)
    historical = render_historical_firmware(data, "")
    lines = [f"## {ROLE_HEADING}", "",
             "This summary also appears in the [README platform summary](../README.md#supported-platforms).", "",
             "> **Note** ExtremeXOS is the former name of Switch Engine (EXOS), and both names refer to the same `exos` family.", "",
             render_role_table(data), ""] + ([historical, ""] if historical else []) + [
             f"### {ROLE_EVIDENCE_HEADING}", "",
             "Each row gives the strongest recorded evidence for a role and build, the number of evidence records, "
             "their dates, the NetOps releases they were recorded with and the build's verification status. "
             "The sections below give the scope and limits of each result. "
             "See [Core firmware checks](../release/support-details.md#core-firmware-checks) "
             "for the exact model and version strings used for connection warnings.", "",
             "| Platform | Role | Build | Evidence | Records | Dates | Releases | Build status |",
             "|---|---|---|---|---|---|---|---|"]
    for row in data["devices"]["rows"]:
        for role in ROLES:
            if role not in row.get("roles", ()):
                continue
            for item in row.get("firmware") or ():
                status, records = item_evidence(item, role, found)
                dates = sorted(date for record in records for date in str(record.get("date", "")).split("/") if date)
                releases = sorted({str(record.get("release")) for record in records}, key=_release_sort_key)
                span = "–" if not dates else dates[0] if dates[0] == dates[-1] else f"{dates[0]} to {dates[-1]}"
                lines.append("| " + " | ".join([row["platform"], role, firmware_name(item), ROLE_STATUS_NAMES[status],
                                               str(len(records)), span, ", ".join(releases) or "–", build_status(item)]) + " |")
    return "\n".join(lines)


def _release_sort_key(release):
    return tuple(int(part) if part.isdigit() else 0 for part in release.split("."))


def evidence_role(evidence):
    """The role whose evidence a record is, from its function.

    Admin: an Admin profile or an admin_* tool.
    Auditor: an Auditor server tool.
    Helper: any other tool, table or catalogue query. Anything else (such as CLI records) counts for no role.
    A known tool decides; the record id (`<x>.admin.<y>`, `<x>.auditor.<y>`) decides only for a record with
    no tool (an action or collection recorded by its profile), see id_role_conflict()."""
    function = evidence.get("function") or {}
    tool = str(function.get("tool") or "")
    record = str(evidence.get("id", ""))
    if "admin_profile" in function or tool.startswith("admin_") or (not tool and ".admin." in record):
        return "Admin"
    if tool in AUDITOR_TOOLS or (not tool and ".auditor." in record):
        return "Auditor"
    return "Helper" if tool or function.get("table") or function.get("queries") else None


def id_role_conflict(evidence):
    """The role that the id of a record names when a tool of the record decides another role, else None."""
    tool = str((evidence.get("function") or {}).get("tool") or "")
    record = str(evidence.get("id", ""))
    named = "Admin" if ".admin." in record else "Auditor" if ".auditor." in record else None
    return named if tool and named and named != evidence_role(evidence) else None


def record_kinds(record):
    kinds = record.get("kind")
    return kinds if isinstance(kinds, list) else ()


def role_evidence(data):
    """(role, platform) -> {build or None: [evidence rows]} for the evidence that the role table counts.

    A record counts only for the exact platform/build pairs of its `build` map; a null build is kept apart (None)
    and never stands for a listed build."""
    found = {}
    for evidence in data["evidence"]:
        role = evidence_role(evidence)
        if role is None or not isinstance(evidence.get("build"), dict):
            continue
        for platform, builds in evidence["build"].items():
            for build in builds if isinstance(builds, list) else ():
                if build is None or isinstance(build, str):
                    found.setdefault((role, platform), {}).setdefault(build, []).append(evidence)
    return found


def item_evidence(item, role, found):
    """The weakest, over the platforms of a listed build, of the strongest evidence of the role, and its records.

    Live needs a record whose kind includes live and whose build map names this platform with one of the build
    strings of the listed item (alternative notations of the same build); unit records never count. A live record
    without a build gives live-unrecorded, except to an item awaiting its live matrix (awaiting_live)."""
    statuses, records = [], []
    listed = item.get("builds") if isinstance(item, dict) else None
    for platform, builds in (listed if isinstance(listed, dict) else {}).items():
        recorded = found.get((role, platform), {})
        best, best_records = None, []
        for build in builds if isinstance(builds, list) else ():
            if build is None:
                continue
            for record in recorded.get(build, ()):
                kinds = record_kinds(record)
                status = "live" if "live" in kinds else "replay" if "replay" in kinds else None
                if status and ROLE_STATUS.index(status) < ROLE_STATUS.index(best):
                    best = status
                if status:
                    best_records.append(record)
        # a build awaiting its live matrix was installed after every record without a build: none stands for it
        unrecorded = [record for record in recorded.get(None, ()) if "live" in record_kinds(record)
                      and not item.get("awaiting_live")]
        if unrecorded and best != "live":
            best = "live-unrecorded"
            best_records += unrecorded
        statuses.append(best)
        records += [record for record in best_records if record not in records]
    if not statuses:
        return None, []
    return max(statuses, key=ROLE_STATUS.index), records


def live_role_scope(data, release):
    """The scope of the live role matrix of `release` from `live_role_scope` in the overview, or None.

    A scope names the platform builds that need live evidence of `release` for every shown role (`builds`) and the
    `baseline_release` whose live evidence (or that of a later release) suffices on every other listed build. A
    release without a scope needs live evidence of that release on every listed build."""
    scope = data.get("live_role_scope")
    scope = scope.get(release) if isinstance(scope, dict) else None
    return scope if isinstance(scope, dict) else None


def live_role_required(scope, release, platform, builds):
    """The releases whose live evidence covers a listed platform build for the live role check of `release`:
    (minimum release, exact). Inside the scope (or without one) only `release` itself counts; outside it the
    baseline release or any later one does."""
    if scope is None or any((platform, build) in build_pairs(scope.get("builds")) for build in builds):
        return release, True
    return str(scope.get("baseline_release")), False


def live_role_gaps(data, release):
    """(row, role, platform, build) of every listed build and shown role without the live evidence it needs.

    Each platform of a listed build is required on its own (evidence of X440-G2 does not stand for X435); the exact
    platform/build pairs of LIVE_ROLE_EXCEPTIONS and UNRECORDED_VERSION_BUILDS are not required. An exception covers its exact build string
    only: the other strings of the item are still required (check_device_roles keeps them alternative notations).
    A release with a live_role_scope needs its own live evidence only on the builds of the scope and the evidence
    of its baseline release (or a later one) elsewhere, see live_role_required()."""
    found = role_evidence(data)
    scope = live_role_scope(data, release)
    gaps = []
    for row in data["devices"]["rows"]:
        for role in ROLES:
            if role not in row.get("roles", ()):
                continue
            for item in row.get("firmware") or ():
                listed = item.get("builds") if isinstance(item, dict) else None
                for platform, builds in (listed if isinstance(listed, dict) else {}).items():
                    builds = [build for build in builds if isinstance(build, str)] if isinstance(builds, list) else []
                    builds = [build for build in builds if not is_excepted(platform, build)]
                    if not builds:
                        continue
                    recorded = found.get((role, platform), {})
                    needed, exact = live_role_required(scope, release, platform, builds)
                    if not any("live" in record_kinds(record) and (
                                   str(record.get("release")) == needed if exact
                                   else RELEASE.match(str(record.get("release")))
                                   and _release_key(str(record.get("release"))) >= _release_key(needed))
                               for build in builds for record in recorded.get(build, ())):
                        gaps.append((row["platform"], role, platform, builds[0]))
    return gaps


def is_excepted(platform, build):
    return (platform, build) in LIVE_ROLE_EXCEPTIONS or f"{platform} {build}" in UNRECORDED_VERSION_BUILDS


def firmware_name(item):
    if not isinstance(item, dict):
        return str(item)
    return f"{item.get('label', '')} {item.get('version', '')}".strip()


def is_historical_firmware(item):
    """Only a marked item made up of exact release exceptions can leave the summary."""
    if not isinstance(item, dict) or item.get("historical") is not True:
        return False
    pairs = build_pairs(item.get("builds"))
    return bool(pairs) and all(is_excepted(*pair) for pair in pairs)


def current_firmware(row):
    return [item for item in row.get("firmware") or () if not is_historical_firmware(item)]


def firmware_text(row):
    names = [firmware_name(item) for item in current_firmware(row)]
    if row.get("firmware_note"):
        names.append(row["firmware_note"])
    return ", ".join(names)


def role_cell(row, role, found):
    """(cell, note): – for a role that NetOps does not provide, ✓ for live evidence on every current build, otherwise
    not verified live; the note gives the scope of the role and the current builds without live evidence."""
    if role not in row.get("roles", ()):
        return "–", ""
    statuses = [(item, item_evidence(item, role, found)[0]) for item in current_firmware(row)]
    parts = [note] if (note := (row.get("role_notes") or {}).get(role)) else []
    for status in ROLE_STATUS[1:]:
        names = [firmware_name(item) for item, found_status in statuses if found_status == status]
        if names:
            parts.append(ROLE_PHRASES[status] + " " + ", ".join(names))
    live = bool(statuses) and all(status == "live" for _, status in statuses)
    awaiting = row.get("awaiting_live")
    if isinstance(awaiting, dict) and (awaited := awaiting.get(role)) and not live:
        parts.append(ROLE_AWAITING % awaited)
    return ("✓" if live else ROLE_NOT_LIVE), "; ".join(parts)


def _status(row, product, qualified):
    if row["release"] == product:
        return "current release"
    if row["release"] == qualified:
        return "last verified release"
    return "historical"


def _date(row):
    return row["date"] + (" (changelog date)" if row.get("date_basis") == "changelog" else "")


def render_hosts(data, product, qualified):
    lines = [f"### {data['hosts']['heading']}", "", data["hosts"]["intro"], "",
             "| Status | Release | Date | Host OS | Architecture | Docker | Evidence | Scope and limits |",
             "|---|---|---|---|---|---|---|---|"]
    for row in sorted(data["hosts"]["rows"], key=lambda r: (_release_key(r["release"]), r["date"]), reverse=True):
        lines.append("| " + " | ".join([_status(row, product, qualified), row["release"], _date(row), row["os"], row["architecture"],
                                         row["docker"], row["evidence"], row.get("limits") or "–"]) + " |")
    lines += ["", "| Status | Release | Date | Client | Version | Client host | Architecture | Evidence | Result |",
              "|---|---|---|---|---|---|---|---|---|"]
    for row in sorted(data["clients"]["rows"], key=lambda r: (_release_key(r["release"]), r["date"]), reverse=True):
        lines.append("| " + " | ".join([_status(row, product, qualified), row["release"], _date(row), row["client"], row["version"],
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
    """The product version when it has host and client evidence, else the newest earlier release that has some.

    The history is dated by the rows of that release. It needs no row for the releases in between."""
    current = current_release(root)
    versions = {row["release"] for group in ("hosts", "clients") for row in data[group]["rows"]}
    if current in versions:
        return current
    earlier = [release for release in versions if _release_key(release) < _release_key(current)]
    return max(earlier, key=_release_key) if earlier else current


# ---------------------------------------------------------------- document parts

def matrix_block(text, data):
    """The matrix from the legend paragraph to the end marker."""
    start = re.search(r"(?m)^" + re.escape(data["matrix"]["start"]), text)
    if not start:
        return None
    end = re.compile(r"(?m)^" + re.escape(data["matrix"]["end"])).search(text, start.start())
    if not end:
        return None
    return text[start.start():end.start()].rstrip("\n"), (start.start(), end.start())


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
    current = qualification_release(root, data)
    readme = (root / README).read_text(encoding="utf-8")
    verified = (root / VERIFIED).read_text(encoding="utf-8")
    if found := matrix_block(verified, data):
        verified = _splice(verified, found[1], render_matrix(data) + "\n\n")
    if summary := section(readme, SUMMARY_HEADING):
        readme = _splice(readme, summary[1], render_readme_summary(data, current) + "\n\n")
    roles = render_role_section(data) + "\n\n"
    if existing := section(verified, ROLE_HEADING):
        verified = _splice(verified, existing[1], roles)
    elif anchor := re.search(r"(?m)^## " + re.escape(ROLE_INSERT_BEFORE), verified):
        verified = verified[:anchor.start()] + roles + verified[anchor.start():]
    intro = paragraph_starting(verified, data["matrix"]["verified_intro"].split("{letters}")[0][:40])
    if intro:
        verified = _splice(verified, intro[1], render_verified_intro(data))
    if qualification := data.get("helper_qualification"):
        existing = section(verified, qualification["heading"])
        if existing:
            verified = _splice(verified, existing[1], render_helper_qualification(data) + "\n\n")
    hosts = render_hosts(data, current_release(root), current)
    existing = section(verified, data["hosts"]["heading"])
    if existing:
        verified = _splice(verified, existing[1], hosts + "\n\n")
    else:
        anchor = re.search(r"(?m)^## " + re.escape(data["hosts"]["insert_before"]), verified)
        if anchor:
            verified = verified[:anchor.start()] + hosts + "\n\n" + verified[anchor.start():]
    return {README: readme, VERIFIED: verified}


# ---------------------------------------------------------------- registry

def tool_names_by_role(root, helper=None):
    by_role = {"Helper": set((helper if helper is not None else helper_registry(root))["tools"])}
    for role, path, variable in (("Auditor", "components/netops-auditor/src/netops_auditor/mcp_server.py", "TOOL_NAMES"),
                                 ("Admin", "components/netops-admin/src/netops_admin/mcp_server.py", "TOOL_NAMES")):
        names = by_role[role] = set()
        for node in ast.parse((Path(root) / path).read_text(encoding="utf-8")).body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if any(getattr(target, "id", None) == variable for target in targets):
                    value = node.value
                    keys = value.keys if isinstance(value, ast.Dict) else getattr(value, "elts", [])
                    names |= {key.value for key in keys if isinstance(key, ast.Constant)}
    return by_role


def _probe(root, role, source, python=None):
    result = subprocess.run([python or sys.executable, "-I", "-B", "-c", source, str(Path(root).resolve())],
                            capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise EvidenceError(f"{role} registry unreadable: " + (result.stderr.strip().splitlines() or ["no output"])[-1])
    return json.loads(result.stdout)


def auditor_registry(root, python=None):
    """Auditor platform key -> its inventory aliases, as the Auditor of the tree registers them."""
    return _probe(root, "Auditor", AUDITOR_PROBE, python)


def _assignment(tree, path, name):
    values = [node.value for node in tree.body if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    if len(values) != 1:
        raise EvidenceError(f"{path}: expected one assignment to {name}")
    return values[0]


def _platform_keys(tree, path, name, *, allowed=()):
    mapping = _assignment(tree, path, name)
    if not isinstance(mapping, ast.Dict):
        raise EvidenceError(f"{path}: no {name} dictionary")
    keys, unpacked = set(), set()
    for key, value in zip(mapping.keys, mapping.values):
        match key, value:
            case ast.Constant(value=str(platform)), _:
                keys.add(platform)
            case None, ast.Attribute(value=ast.Name(id="_cs"), attr=attr) if attr in allowed and attr not in unpacked:
                unpacked.add(attr)
            case None, _:
                raise EvidenceError(f"{path}:{value.lineno}: unsupported dictionary unpacking in {name}")
            case _:
                raise EvidenceError(f"{path}:{key.lineno}: expected a literal platform name in {name}")
    return keys, unpacked


def _admin_platforms(root):
    """Read literal keys and the two known Cisco dictionaries without executing either module."""
    admin = ast.parse((Path(root) / ADMIN_PROFILES).read_text(encoding="utf-8"), filename=ADMIN_PROFILES)
    keys, unpacked = _platform_keys(admin, ADMIN_PROFILES, "PLATFORM_NAMES", allowed=CISCO_PLATFORM_DICTS)
    if not unpacked:
        return keys
    if unpacked != CISCO_PLATFORM_DICTS:
        raise EvidenceError(f"{ADMIN_PROFILES}: expected both Cisco platform dictionaries")
    match _assignment(admin, ADMIN_PROFILES, "_cs"):
        case ast.Call(func=ast.Attribute(value=ast.Name(id="plugin_host"), attr="cisco_layer"),
                      args=[ast.Constant(value="plan.areq")], keywords=[]):
            pass
        case _:
            raise EvidenceError(f"{ADMIN_PROFILES}: expected _cs from plugin_host.cisco_layer('plan.areq')")
    plugin = ast.parse((Path(root) / CISCO_AREQ).read_text(encoding="utf-8"), filename=CISCO_AREQ)
    for name in sorted(unpacked):
        plugin_keys, _ = _platform_keys(plugin, CISCO_AREQ, name)
        keys.update(plugin_keys)
    return keys


def role_platforms(root):
    """Role -> the platform keys the product registers for it (Auditor PLATFORMS, Admin PLATFORM_NAMES)."""
    return {"Auditor": set(auditor_registry(root)), "Admin": _admin_platforms(root)}


def helper_registry(root, python=None):
    return _probe(root, "Helper", REGISTRY_PROBE, python)


def admin_profiles(root, python=None):
    profiles = {}
    for data in _probe(root, "Admin", ADMIN_PROBE, python):
        key = data["platform"], data["table"]
        if key in profiles:
            raise EvidenceError(f"duplicate Admin profile: {key}")
        profiles[key] = data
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
    found = matrix_block(verified, data)
    matrix = found[0] if found else None
    if matrix is None:
        findings.add("copy", f"{VERIFIED}: matrix block not found")
    else:
        if matrix != block:
            findings.add("copy", f"{VERIFIED}: matrix differs from the evidence overview ({_first_difference(matrix, block)})")
        for marker in sorted(set(matrix) & set(LETTERED), key=LETTERED.index):
            if not re.search(r"(?m)^" + marker + " ", matrix):
                findings.add("legend", f"{VERIFIED}: lettered marker {marker} has no note")
    if paragraph_starting(readme, data["matrix"]["start"]) or paragraph_starting(readme, "| OS (profile) |"):
        findings.add("copy", f"{README}: the full matrix belongs only in {VERIFIED}")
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
    current = qualification_release(root, data)
    summary = section(readme, SUMMARY_HEADING)
    expected_summary = render_readme_summary(data, current)
    if not summary:
        findings.add("copy", f"{README}: section '{SUMMARY_HEADING}' not found")
    elif (actual := summary[0].rstrip("\n")) != expected_summary:
        findings.add("copy", f"{README}: platform summary differs from the evidence overview ({_first_difference(actual, expected_summary)})")
    roles = section(verified, ROLE_HEADING)
    expected_roles = render_role_section(data)
    if not roles:
        findings.add("copy", f"{VERIFIED}: section '{ROLE_HEADING}' not found")
    elif (actual := roles[0].rstrip("\n")) != expected_roles:
        findings.add("copy", f"{VERIFIED}: role table differs from the evidence overview ({_first_difference(actual, expected_roles)})")
    # The two copies of the role table must be the same bytes, also where both differ from the overview.
    table = render_role_table(data)
    if summary and roles and (table in summary[0]) != (table in roles[0]):
        findings.add("copy", f"{README} and {VERIFIED}: the role tables are not identical")
    check_naming(data, [(f"{VERIFIED} matrix", matrix),
                        (f"{README} platform summary", summary[0] if summary else None),
                        (f"{VERIFIED} role table", roles[0] if roles else None)], findings)
    hosts = section(verified, data["hosts"]["heading"])
    expected_hosts = render_hosts(data, current_release(root), current)
    if not hosts:
        findings.add("hosts", f"{VERIFIED}: section '{data['hosts']['heading']}' (hosts and clients by release) not found")
    elif (actual := hosts[0].rstrip("\n")) != expected_hosts:
        findings.add("hosts", f"{VERIFIED}: host and client tables differ from the evidence overview ({_first_difference(actual, expected_hosts)})")
    check_qualification(data, current, findings)


def check_qualification(data, current, findings):
    if not any(row["release"] == current for row in data["hosts"]["rows"]):
        findings.add("hosts", f"the overview has no host qualification for {current}")
    for client in CLIENTS:
        versions = {row["version"] for row in data["clients"]["rows"]
                    if row["release"] == current and row["client"] == client}
        if len(versions) != 1:
            findings.add("hosts", f"the overview needs one version of {client} for {current}")
        elif not any(row["release"] == current and row["client"] == client and
                     re.match(r"(PASS|FAIL)\b", row["result"]) for row in data["clients"]["rows"]):
            findings.add("hosts", f"the overview has no acceptance result for {client} for {current}")


def role_aliases(root):
    """Role -> {platform key or alias: platform key} of the Auditor and Admin registries of the code."""
    return {
        "Auditor": {name: key for key, aliases in auditor_registry(root).items() for name in (key, *aliases)},
        "Admin": {key: key for key in _admin_platforms(root)},
    }


def evidence_platform_key(evidence, role, aliases):
    """The Auditor or Admin platform key of the code that an evidence row exercises, or None."""
    function = evidence.get("function") or {}
    if role == "Admin" and function.get("admin_profile"):
        name = function["admin_profile"][0]
    else:
        name = function.get("profile")
    return aliases.get(role, {}).get(name)


def check_firmware(row, data, evidenced_builds, findings):
    """Each tested firmware build is catalogued, evidenced and includes the shown version."""
    name = row.get("platform")
    platforms = set(row.get("platforms") or ())
    items = row.get("firmware")
    if not isinstance(items, list) or not items:
        findings.add("devices", f"{name}: no tested firmware")
        return
    covered = set()
    for item in items:
        if not isinstance(item, dict):
            findings.add("devices", f"{name}: tested firmware {item!r} needs a label, a shown version and platform builds")
            continue
        label, builds = firmware_name(item), item.get("builds")
        if (not isinstance(item.get("label"), str) or not item["label"] or not isinstance(item.get("version"), str)
                or not item["version"] or not build_pairs(builds) or None in {b for _, b in build_pairs(builds)}):
            findings.add("devices", f"{name}: tested firmware {label} needs a label, a shown version and platform builds")
            continue
        if "historical" in item and not is_historical_firmware(item):
            findings.add("devices", f"{name}: tested firmware {label} can only be marked historical with exact "
                         "live role release exceptions")
        # awaiting_live "1.0.N": a build listed for the live role matrix of that release before its evidence exists;
        # --check-live-roles still requires its live evidence.
        awaiting = item.get("awaiting_live")
        if awaiting is not None and not (isinstance(awaiting, str) and RELEASE.match(awaiting)):
            findings.add("devices", f"{name}: tested firmware {label} has awaiting_live {awaiting!r}, not a release 1.0.N")
        for platform, versions in builds.items():
            if platform not in platforms:
                findings.add("devices", f"{name}: tested firmware {label} names {platform}, which the row does not list")
                continue
            covered.add(platform)
            for build in versions:
                if build not in data["platforms"].get(platform, {}).get("builds", ()):
                    findings.add("devices", f"{name}: tested firmware {label} names build {build} of {platform}, "
                                 "which the platform catalogue does not record")
                elif (platform, build) not in evidenced_builds and awaiting is None:
                    findings.add("devices", f"{name}: tested firmware {label} has no live or replay evidence "
                                 f"for {platform} build {build}")
                if item["version"] not in build:
                    findings.add("devices", f"{name}: tested firmware {label} shows {item['version']}, "
                                 f"but the recorded {platform} build is {build}")
    for platform in sorted(platforms - covered):
        findings.add("devices", f"{name}: platform {platform} has no tested firmware")


def check_device_roles(root, data, findings, helper=None):
    """The roles of the role table agree with the evidence of each listed build and with the registries of the code.

    A role that the code registers for a row (its `registry` keys) and that live evidence records must be shown; a
    shown role needs registered platform keys and live or replay evidence on a listed build; the Auditor and Admin
    evidence of a row must exercise a platform key that the row maps; every catalogued platform is in exactly one
    row or named in `devices.unlisted` with its reason. The notes of the role cells are generated from the same
    evidence, so a ✓ always rests on live evidence on every current build. Each listed
    platform and build pair needs at least one live or replay record, regardless of role."""
    try:
        tools = tool_names_by_role(root, helper)
    except (EvidenceError, OSError, SyntaxError, UnicodeError) as error:
        findings.add("devices", f"role registry unreadable: {error}")
        tools = {}
    try:
        registered = role_platforms(root)
        aliases = role_aliases(root)
    except (EvidenceError, OSError, SyntaxError, UnicodeError) as error:
        findings.add("devices", f"role registry unreadable: {error}")
        registered = aliases = None
    found = role_evidence(data)
    evidenced_builds = set()
    for evidence in data["evidence"]:
        if {"live", "replay"}.intersection(evidence.get("kind") or ()):
            evidenced_builds.update(build_pairs(evidence.get("build")))
        tool = (evidence.get("function") or {}).get("tool")
        code_roles = sorted(role for role, names in tools.items() if tool in names)
        if code_roles and evidence_role(evidence) not in code_roles:
            findings.add("devices", f"evidence {evidence.get('id')}: counted for {evidence_role(evidence)}, "
                         f"but the code registers {tool} for {', '.join(code_roles)}")
    rows = data["devices"]["rows"]
    unlisted = data["devices"].get("unlisted")
    if not isinstance(unlisted, dict):
        findings.add("devices", "devices.unlisted must map platform IDs to the reason they have no row")
        unlisted = {}
    listed = {}
    for row in rows:
        for platform in row.get("platforms") or ():
            listed.setdefault(platform, []).append(row.get("platform"))
    for platform, names in sorted(listed.items()):
        if len(names) > 1:
            findings.add("devices", f"platform {platform} is listed in several rows: {', '.join(names)}")
    for platform in data["platforms"]:
        if platform not in listed and not (isinstance(unlisted.get(platform), str) and unlisted[platform].strip()):
            findings.add("devices", f"platform {platform} of the platform catalogue has no row and no reason "
                         "in devices.unlisted")
    for platform in sorted(unlisted):
        if platform in listed:
            findings.add("devices", f"platform {platform} is listed in a row and in devices.unlisted")
        elif platform not in data["platforms"]:
            findings.add("devices", f"devices.unlisted names the unknown platform {platform}")
    for row in rows:
        platforms = set(row.get("platforms", ()))
        if not platforms or platforms - data["platforms"].keys():
            findings.add("devices", f"{row['platform']}: expected known platform IDs")
        check_firmware(row, data, evidenced_builds, findings)
        declared = set(row.get("roles", ()))
        for role in [role for role in ROLES if role in declared]:
            statuses = {item_evidence(item, role, found)[0] for item in row.get("firmware") or () if isinstance(item, dict)}
            if not statuses - {None}:
                findings.add("devices", f"{row['platform']}: {role} has no live or replay evidence on the listed builds")
        for role in ROLES:
            if role not in declared and any("live" in (record.get("kind") or ()) for platform in platforms
                                            for records in found.get((role, platform), {}).values() for record in records):
                findings.add("devices", f"{row['platform']}: {role} is missing despite live evidence")
        unknown_roles = declared - set(ROLES)
        if unknown_roles:
            findings.add("devices", f"{row['platform']}: unknown roles {', '.join(sorted(unknown_roles))}")
        if "Helper" not in declared:
            findings.add("devices", f"{row['platform']}: every listed platform needs Helper")
        notes = row.get("role_notes") or {}
        for role in sorted(set(notes) - declared):
            findings.add("devices", f"{row['platform']}: scope note for {role}, which the row does not show")
        awaiting = row.get("awaiting_live", {})
        if not isinstance(awaiting, dict):
            findings.add("devices", f"{row['platform']}: awaiting_live must map shown roles to a release 1.0.N")
            awaiting = {}
        for role, release in sorted(awaiting.items()):
            if role not in declared or not RELEASE.match(str(release)):
                findings.add("devices", f"{row['platform']}: awaiting_live {role} {release!r} needs a shown role "
                             "and a release 1.0.N")
        if registered is None:
            continue
        mapping = row.get("registry") or {}
        for role in sorted(set(mapping) - set(registered)):
            findings.add("devices", f"{row['platform']}: registry of {role} is not checked against the code")
        for role, keys in sorted(registered.items()):
            mapped = set(mapping.get(role) or ())
            for key in sorted(mapped - keys):
                findings.add("devices", f"{row['platform']}: {role} platform {key} is not registered in the code")
            if mapped & keys and role not in declared:
                findings.add("devices", f"{row['platform']}: the product registers {role} "
                             f"({', '.join(sorted(mapped & keys))}) but the overview omits it")
            if role in declared and not mapped & keys:
                findings.add("devices", f"{row['platform']}: {role} is shown but the code registers no {role} platform for it")
            # Platform x role: the evidence of the row's platforms must exercise a key that this row maps.
            seen = set()
            for platform in sorted(platforms):
                for records in found.get((role, platform), {}).values():
                    for record in records:
                        if record.get("id") in seen:
                            continue
                        seen.add(record.get("id"))
                        key = evidence_platform_key(record, role, aliases)
                        if key is None:
                            findings.add("devices", f"evidence {record['id']}: {role} platform "
                                         f"{(record.get('function') or {}).get('profile')} is not registered in the code")
                        elif key not in mapped:
                            findings.add("devices", f"{row['platform']}: {role} evidence {record['id']} exercises "
                                         f"{key}, which the row does not map")
    if registered is not None:
        for role, keys in sorted(registered.items()):
            mapped = {key for row in rows for key in (row.get("registry") or {}).get(role, ())}
            for key in sorted(keys - mapped):
                findings.add("devices", f"the code registers {role} platform {key}, but no overview row names it")
    listed_pairs = {pair for row in rows for item in row.get("firmware") or () if isinstance(item, dict)
                    for pair in build_pairs(item.get("builds"))}
    for platform, build in LIVE_ROLE_EXCEPTIONS:
        if (platform, build) not in listed_pairs:
            findings.add("devices", f"live role exception {platform} {build} is not a listed tested firmware build")
    listed_names = {f"{platform} {build}" for platform, build in listed_pairs}
    for name in UNRECORDED_VERSION_BUILDS:
        if name not in listed_names:
            findings.add("devices", f"unrecorded version build {name} is not a listed tested firmware build")
    for release, scope in (data.get("live_role_scope") or {}).items():
        pairs = build_pairs(scope.get("builds")) if isinstance(scope, dict) else set()
        if not RELEASE.match(str(release)) or not pairs or not RELEASE.match(str(scope.get("baseline_release"))) \
                or _release_key(str(scope["baseline_release"])) >= _release_key(str(release)) \
                or not str(scope.get("changed") or "").strip():
            findings.add("devices", f"live role scope {release}: needs a release 1.0.N, a non-empty build map, an "
                         "earlier baseline_release and the changed roles")
        for platform, build in sorted(pairs - listed_pairs):
            findings.add("devices", f"live role scope {release}: {platform} {build} is not a listed tested firmware build")
    for row in rows:
        for item in row.get("firmware") or ():
            listed = item.get("builds") if isinstance(item, dict) else None
            for platform, builds in (listed if isinstance(listed, dict) else {}).items():
                for build in builds if isinstance(builds, list) else ():
                    if is_excepted(platform, build):
                        for other in builds:
                            if other != build and not (isinstance(other, str) and other.startswith(build)
                                                       and ALTERNATIVE_SUFFIX.fullmatch(other[len(build):])):
                                findings.add("devices", f"{row['platform']}: {firmware_name(item)} lists {platform} "
                                             f"{other!r} beside the excepted build {build}, which is not an "
                                             f"alternative notation of it")
    for evidence in data["evidence"]:
        named = id_role_conflict(evidence)
        if named:
            findings.add("evidence", f"{evidence.get('id')}: the id names {named}, but the tool "
                         f"{evidence['function']['tool']} makes the record {evidence_role(evidence)} evidence")


def _first_difference(left, right):
    a, b = left.splitlines(), right.splitlines()
    for number, (x, y) in enumerate(zip(a, b), 1):
        if x != y:
            column = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
            return f"block line {number}: {x[max(0, column - 20):column + 40]!r} vs {y[max(0, column - 20):column + 40]!r}"
    return f"{len(a)} vs {len(b)} lines"


def check_registry(root, data, findings, python=None, *, registry=None, profiles=None):
    try:
        if registry is None:
            registry = helper_registry(root, python)
        if profiles is None:
            profiles = admin_profiles(root, python)
    except (EvidenceError, OSError, ValueError, subprocess.SubprocessError) as error:
        findings.add("registry", str(error))
        return
    tools = set().union(*tool_names_by_role(root, registry).values())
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


def check_admin(root, data, findings, profiles=None):
    if profiles is None:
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
    try:
        helper = helper_registry(root, python)
        profiles = admin_profiles(root, python)
    except (EvidenceError, OSError, ValueError, subprocess.SubprocessError) as error:
        findings.add("registry", str(error))
        return data, findings
    check_device_roles(root, data, findings, helper)
    check_registry(root, data, findings, registry=helper, profiles=profiles)
    check_admin(root, data, findings, profiles)
    return data, findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=str(HERE.parent), help="repository tree to check (default: this tree)")
    parser.add_argument("--evidence", default=str(DEFAULT_EVIDENCE), help="evidence overview (JSON)")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true", help="compare the documents and the code with the overview")
    action.add_argument("--generate", choices=("matrix", "summary", "roles", "hosts", "verified-intro", "all", "docs"))
    action.add_argument("--check-live-roles", action="store_true",
                        help="exit 1 unless every shown role has live evidence from --release on every listed build "
                             "(except the exact builds of LIVE_ROLE_EXCEPTIONS; with a live_role_scope of the release, "
                             "the builds outside it need live evidence of its baseline release or later)")
    parser.add_argument("--release", help="with --check-live-roles: the NetOps release (1.0.N) of the live evidence")
    parser.add_argument("--enforce", action="store_true", help="with --check: exit 1 on any finding (from the freeze on)")
    parser.add_argument("--output", help="file (or directory for --generate docs) instead of standard output")
    args = parser.parse_args(argv)
    if args.check_live_roles and not RELEASE.match(args.release or ""):
        parser.error("--check-live-roles needs --release 1.0.N")
    try:
        if args.check_live_roles:
            data = load_evidence(args.evidence)
            gaps = live_role_gaps(data, args.release)
            awaited = {(row["platform"], role) for row in data["devices"]["rows"]
                       if isinstance(row.get("awaiting_live"), dict)
                       for role, release in row["awaiting_live"].items() if release == args.release}
            scope = live_role_scope(data, args.release)
            inside = 0
            for row, role, platform, build in gaps:
                mark = " (awaiting the live matrix)" if (row, role) in awaited else ""
                needed, exact = live_role_required(scope, args.release, platform, [build])
                inside += exact
                wanted = needed if exact else f"{needed} or later (outside the {args.release} scope)"
                print(f"MISSING live {wanted}: {row} / {role} / {platform} {build}{mark}")
            for name in (*(f"{platform} {build}" for platform, build in LIVE_ROLE_EXCEPTIONS),
                         *UNRECORDED_VERSION_BUILDS):
                print(f"EXCEPTION {name}: existing evidence kept, not required")
            if scope is not None:
                print(f"SCOPE {args.release}: live evidence of {args.release} required on "
                      f"{len(build_pairs(scope.get('builds')))} platform build(s); elsewhere live evidence of "
                      f"{scope.get('baseline_release')} or later; missing {inside} inside, {len(gaps) - inside} outside")
            print(f"support_matrix: live roles {args.release}: {'FAIL' if gaps else 'PASS'}, {len(gaps)} missing "
                  "platform/role/build triple(s)")
            return 1 if gaps else 0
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
        current = qualification_release(args.root, data)
        parts = {"matrix": render_matrix(data), "summary": render_readme_summary(data, current),
                 "roles": render_role_section(data),
                 "hosts": render_hosts(data, current_release(args.root), current), "verified-intro": render_verified_intro(data)}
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
