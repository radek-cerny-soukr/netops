import argparse
import ast
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tokenize
import tomllib

def legacy(root):
    spec = importlib.util.spec_from_file_location("source_privacy_rules", root / "scripts/check_release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ALLOWED_DOMAINS += ("chatgpt.com", "claude.com", "ghcr.io", "cisecurity.org")
    # the two public Discord hosts that `netops check-intent --notify` accepts for its webhook (notify.DISCORD_WEBHOOK)
    module.ALLOWED_DOMAINS += ("discord.com", "discordapp.com")
    # the OIDC token issuer of GitHub Actions, the issuer of the release signing identity (cosign verify-blob)
    module.ALLOWED_DOMAINS += ("token.actions.githubusercontent.com",)
    # protocol constants that real device output prints: the Ethernet broadcast address (FortiOS interface and
    # STP listings) and OSPF AllDRouters, the IANA group next to the already accepted AllSPFRouters (IOS XE)
    module.ALLOWED_LITERALS = module.ALLOWED_LITERALS | {"ff:ff:ff:ff:ff:ff", "224.0.0.6"}
    return module

VENDORED_SCHEMA_PINS = {
    "release/schema/cyclonedx-1.7/PROVENANCE.json": "1582c046da37af18f27008d49761e5a94efff65e0ebdde56cacd73672c99b778",
    "release/schema/cyclonedx-1.7/bom-1.7.schema.json": "df472ef4aaf593904c479293723a1a5c191d6672715c93b3c0b5c318f3914221",
    "release/schema/cyclonedx-1.7/spdx.schema.json": "54a6288292bc6c90b0d3952f5f939f17436fa76704ffe68a46e5b78539c7cc1b",
    "release/schema/cyclonedx-1.7/jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "release/schema/cyclonedx-1.7/cryptography-defs.schema.json": "018ea7f78b5208ec647cfd10f669cc9c26aba6aceb79c4da7f9c0ef4c99b60de",
}

def pinned_vendored_schema(relative, text):
    expected = VENDORED_SCHEMA_PINS.get(relative)
    return expected is not None and hashlib.sha256(text.encode("utf-8")).hexdigest() == expected

ESCAPE_SEQUENCE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8}))")

# Report matching shapes by type and location without echoing line contents. The patterns describe general shapes
# of lab identifiers; they do not list the names of any particular lab. A list of concrete names can be passed with
# --private-names (see load_private_names); this public gate neither holds nor prints such a list.
NETWORK_PLATFORM = (r"(?:v?junos|vsrx|srx|v?mx|nxos|n9kv|ios(?:v(?:l2)?|xe|xr)?|iol(?:xe|l2)?|c?eos|veos|exos|x4[0-9]{2}"
                    r"|forti[a-z]*|fgt|fg|fsw|fap|fad|fadc|ruckus|unleashed|voss|vyos|csr[0-9]*v?)")
LAB_IDENTIFIER_PATTERNS = (
    ("vm number", re.compile(r"\bVM[ _-]?[0-9]{3}\b", re.IGNORECASE)),
    # a host name such as rpi<N>-<role>; the model abbreviation RPi5 on its own stays allowed
    ("host name", re.compile(r"\brpi[0-9]+-[a-z]", re.IGNORECASE)),
    ("internal address", re.compile(r"(?<![\d.])192\.168\.")),
    ("internal address", re.compile(r"(?<![\d.])10\.255\.")),
    ("serial number", re.compile(r"\bFGT(?!EXAMPLE[0-9]{7}\b)[0-9A-Z]{10,}\b", re.IGNORECASE)),
    ("task reference", re.compile(r"\bnetops-(?:provoz-)?20[0-9]{6}-", re.IGNORECASE)),
    ("task reference", re.compile(r"\bnetops-t[0-9]+\b", re.IGNORECASE)),
    ("task reference", re.compile(r"\btask[ _-]?#?[0-9]{2,}\b", re.IGNORECASE)),
    # Short task references in prose, filenames and Python identifiers: two or three digits, then -rv, -r<N>
    # or r<N>, optionally followed by rv (also after `_`); a Junos build string `builder_junos_<NNN>_r<N>` is not one.
    ("task reference", re.compile(
        r"(?<![a-z0-9])(?<![0-9]\.)(?<!builder_junos_)[0-9]{2,3}[-_]?r(?:v|[0-9]+(?:[-_]?rv)?)(?![a-z0-9])",
        re.IGNORECASE,
    )),
    ("evidence path", re.compile(r"task-evidence/", re.IGNORECASE)),
    # A lab alias of a device: a site or role prefix (one letter, optionally with two or three digits) and a hyphen
    # before a network platform name, such as `x-junos` or `k12-fortigate-2`. A numbered prefix is an alias in any
    # case (`K12-FORTIGATE` as a device prints it); a single letter only in lower case, so that catalog keys such as
    # `C-NXOS` stay allowed.
    ("device alias", re.compile(r"(?<![A-Za-z0-9-])(?:[a-z]|[A-Za-z][0-9]{2,3})-(?i:" + NETWORK_PLATFORM
                                + r")(?:-[A-Za-z0-9]+)*(?![A-Za-z0-9])")),
    # a host name from a platform abbreviation and a number only, such as `fsw-123`; models such as FG-60F end in a letter
    ("device alias", re.compile(r"(?<![a-z0-9-])(?:fgt|fg|fsw|fap|fad|fadc|exos|srx)-[0-9]{3,}(?![a-z0-9])", re.IGNORECASE)),
    # a hypervisor host of a lab, such as `pve-lab2` or `esxi_lab`
    ("lab host", re.compile(r"(?<![a-z0-9])(?:esxi|proxmox|pve|hyper-?v|vsphere|vcenter)[-_]?lab[a-z0-9-]*", re.IGNORECASE)),
)

LAB_TOKEN = re.compile(r"[\w.-]+")
LAB_TOKEN_SEPARATOR = re.compile(r"([.-])")
LAB_ESCAPED_WHITESPACE = re.compile(r"\\[nrt]")
LAB_GROUP = re.compile(r"\bg[0-9]{2,3}(?:r[0-9]+|[a-z])?\b", re.IGNORECASE)
LAB_FIXTURE_GROUP = re.compile(r"(?<![a-z0-9])g[0-9]{2,3}(?:r[0-9]+|[a-z])?(?![a-z0-9])", re.IGNORECASE)
PRIVATE_NAME_KINDS = frozenset({"host name", "lab name", "domain name", "device name", "account name"})

# Files that the lab identifier check skips, each with its purpose and the branches that carry it. Every other
# check of this gate still applies to them. In a release run (--release) the task branch records are scanned like
# every other file: a release tree carries none of them.
LAB_SCAN_EXEMPT = {
    "TASK.md": ("the assignment of a worker task", "task branches only"),
    "RESULT.md": ("the result record of a worker task", "task branches only"),
    "ref/src/release-check.sh": ("the maintainer's evidence check that a worker runs before committing a result",
                                 "task branches only"),
    "release/check_source.py": ("this gate: it holds the shapes it searches for", "every branch"),
    "release/tests/test_source_gate.py": ("the tests of these shapes", "every branch"),
}
TASK_BRANCH_ONLY = "task branches only"

# Internal task markers (work package codes, review rounds, integration runs and test evidence of the maintainer's
# process) in comments, docstrings and text. They are reported; whether they block is decided in check().
TASK_MARKER_PATTERNS = (
    # a version and a work package code: `1.0.9 Z7`, `1.0.9 Z7-R r2`, `1.0.9 Z7-q2`
    ("work package", re.compile(r"\b1\.0\.[0-9]+ [A-Z][0-9]+[a-z]?(?:-[A-Za-z0-9]+)*\b")),
    # a version and an upper-case work package name: `1.0.9 FOO-BAR-BAZ`
    ("work package", re.compile(r"\b1\.0\.[0-9]+ (?!(?:NX-OS|IOS-XE|IOS-XR)\b)[A-Z]{2,}(?:-[A-Z0-9]+)+\b")),
    # a comment, docstring or parenthesis that opens with a version and a lower-case work package name:
    # `# 1.0.9 port rules:`, `(1.0.9 port rules r2)`
    ("work package", re.compile(
        r"(?:#|\"\"\"|\()[ \t]*1\.0\.[0-9]+ (?!(?:and|or|to|for|and earlier|and later)\b)[a-z][a-z0-9]*(?: [a-z][a-z0-9]*)+"
        r"(?: [A-Z][A-Z0-9-]*[0-9]+)?(?: r[0-9]+(?:/r[0-9]+)*)?(?: \([^)\n]*\))?[:,)]")),
    # a review round of a work item: `Z7-R r2:`, `port rules r2 (review finding 1)`
    ("review round", re.compile(r"(?<=[A-Za-z0-9]) r[0-9]+(?:/r[0-9]+)*(?= \(review finding\b|:)")),
    ("review round", re.compile(r"\breview finding [0-9]+\b")),
    ("design reference", re.compile(r"\(design [A-Z]\b|\bdesign [A-Z] [0-9]")),
    ("integration run", re.compile(r"\bIntegration [0-9]{2,}\b")),
    ("test evidence", re.compile(r"\bIT case\b|\btask evidence\b")),
)
TASK_MARKER = "task marker"
RELEASE_STATE = "release-state text"

class ReportedFinding(str):
    """A finding of a check that reports before the release freeze: task markers (A1.8) and release-state text (DK1).

    The class is given where the finding is made. Whether a finding blocks never depends on its formatted text, so a
    path or a line that happens to contain the same words cannot turn another finding into a report.
    """

def load_private_names(path):
    """Concrete names to refuse, one per line: `<kind><TAB><name>` or `<name>` (kind `lab name`); `#` starts a comment.

    The operator's non-public check keeps this list outside the product and passes it with --private-names. Names
    are compared in lower case with the same tokens as before (whole words and their `-`/`.` separated runs); a
    finding names only the kind and the line, never the name.
    """
    names = {}
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        kind, separator, name = line.rpartition("\t")
        kind = kind.strip() if separator else "lab name"
        name = name.strip().lower()
        if kind not in PRIVATE_NAME_KINDS or not name or not LAB_TOKEN.fullmatch(name):
            raise ValueError("private names line %d: expected `<kind><TAB><name>` with a kind of %s" % (
                number, ", ".join(sorted(PRIVATE_NAME_KINDS))))
        names[name] = kind
    return names

def lab_token_candidates(line):
    """Lowercase words of a line (letters, digits, `_`, `-`, `.`) and every run of their `-`/`.` separated parts."""
    for token in LAB_TOKEN.findall(line.lower()):
        pieces = LAB_TOKEN_SEPARATOR.split(token)
        for first in range(0, len(pieces), 2):
            for last in range(first, len(pieces), 2):
                candidate = "".join(pieces[first:last + 1])
                if candidate:
                    yield candidate

def lab_identifier_types(line, group_pattern=LAB_GROUP, private_names=None):
    types = [kind for kind, pattern in LAB_IDENTIFIER_PATTERNS if pattern.search(line)]
    if group_pattern.search(line):
        types.append("group reference")
    if private_names:
        types += [private_names.get(candidate) for candidate in lab_token_candidates(line)]
    return [kind for kind in dict.fromkeys(types) if kind]

def lab_scan_exempt(relative, release=False):
    purpose = LAB_SCAN_EXEMPT.get(relative)
    return purpose is not None and not (release and purpose[1] == TASK_BRANCH_ONLY)

def python_group_names(text):
    """Line number -> (start, end) columns of Python NAME tokens shaped like a group reference (`g12`, `g12r2`)."""
    names = {}
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.NAME and LAB_GROUP.fullmatch(token.string):
                names.setdefault(token.start[0], []).append((token.start[1], token.end[1]))
    except (tokenize.TokenError, SyntaxError):
        pass  # still scan every line of partial or malformed Python
    return names

def lab_identifier_errors(relative, text, private_names=None, release=False):
    if lab_scan_exempt(relative, release):
        return []
    path = Path(relative)
    group_pattern = LAB_FIXTURE_GROUP if "fixtures" in path.parts else LAB_GROUP
    # Evidence logs are checked below. The worker's evidence directory itself
    # conveys the task ID as part of the required log location.
    checked_path = "/".join(path.parts[2:]) if path.parts[:1] == ("task-evidence",) else relative
    path_group = LAB_FIXTURE_GROUP if "tests" in path.parts else LAB_GROUP
    errors = [f"{relative}:0: lab identifier ({kind})"
              for kind in lab_identifier_types(checked_path, path_group, private_names)]
    python_names = python_group_names(text) if path.suffix.lower() == ".py" else {}
    for number, line in enumerate(text.split("\n"), 1):
        for start, end in python_names.get(number, ()):
            # A Python binding shaped like a group reference is a task marker (task_marker_errors), not a lab name.
            line = line[:start] + " " * (end - start) + line[end:]
        variants = [line]
        try:
            variants.append(decode_text_escapes(line))
        except ValueError:
            pass  # privacy_text already reports the unusable escape for this file
        variants.extend(LAB_ESCAPED_WHITESPACE.sub(" ", variant) for variant in tuple(variants))
        types = dict.fromkeys(kind for variant in dict.fromkeys(variants)
                              for kind in lab_identifier_types(variant, group_pattern, private_names))
        errors += [f"{relative}:{number}: lab identifier ({kind})" for kind in types]
    return errors

def task_marker_errors(relative, text, release=False):
    """Internal task markers by line and kind (A1.8); the line contents are not repeated."""
    if lab_scan_exempt(relative, release):
        return []
    errors = []
    python_names = python_group_names(text) if Path(relative).suffix.lower() == ".py" else {}
    for number, line in enumerate(text.split("\n"), 1):
        kinds = [kind for kind, pattern in TASK_MARKER_PATTERNS if pattern.search(line)]
        if number in python_names:
            kinds.append("group identifier")
        errors += [ReportedFinding(f"{relative}:{number}: {TASK_MARKER} ({kind})") for kind in dict.fromkeys(kinds)]
    return errors

def decode_text_escapes(text):
    for _ in range(8):
        decoded = ESCAPE_SEQUENCE.sub(
            lambda match: chr(int(next(value for value in match.groups() if value), 16)), text)
        if decoded == text:
            return decoded
        text = decoded
    if ESCAPE_SEQUENCE.search(text):
        raise ValueError("Escape nesting exceeds the privacy scan limit")
    return text

def decoded_json_strings(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from decoded_json_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from decoded_json_strings(item)
    elif isinstance(value, str):
        yield value

# One counter of `diagnose vpn ike errors` (FortiOS) ends in a label that is also a top-level domain. Only the whole
# counter line of a capture of this command is skipped; every other name in it is still checked.
FORTIOS_IKE_ERRORS_FIXTURE = re.compile(
    r"components/netops-helper/tests/fixtures/real/fortinet/[^/]+/[^/]*__vpn_ike_errors\.txt")
FORTIOS_IKE_COUNTER = re.compile(r"^conn\.auto\.discovery\.reply\.nat\.me: [0-9]+$", re.M)

def privacy_text_once(rules, relative, text, domains=True):
    checked = re.sub(r"(?i)\braspberry\s+pi\s+os(?:\s+64)?\b", "Supported ARM operating system", text)
    checked = re.sub(r"(?i)\braspberry\s+pi\s+[0-9]+\b", "Supported ARM board model", checked)
    # exactly the Admin name of that system, the file that identifies it and the key of its read; not part of a longer name
    checked = re.sub(r"(?<![\w.-])(?:raspberry-pi-os|rpi_issue)(?![\w-]|\.\w)|/etc/rpi-issue(?![\w-]|\.\w)",
                     "supported-arm-system", checked)
    errors = []
    if any(marker.search(relative) for marker in rules.PRIVATE_MARKERS):
        errors.append("private marker in path: " + relative)
    if any(marker.search(checked) for marker in rules.PRIVATE_MARKERS):
        errors.append("private marker in " + relative)
    if any(marker.search(text) for marker in rules.CREDENTIAL_MARKERS):
        errors.append("credential-shaped material in " + relative)
    errors.extend(rules._pem_material_errors(relative, text))
    if FORTIOS_IKE_ERRORS_FIXTURE.fullmatch(relative):
        text = FORTIOS_IKE_COUNTER.sub("ike counter", text)
    if rules._address_errors(relative, text, domains and Path(relative).suffix.lower() in rules.DOMAIN_SUFFIXES):
        errors.append("network or domain material in " + relative)
    return errors

def privacy_text(rules, relative, text):
    domains = not pinned_vendored_schema(relative, text)
    variants = [text]
    if Path(relative).suffix.lower() == ".json":
        try:
            decoded = json.loads(text)
        except ValueError:
            pass
        else:
            variants.append(chr(10).join(decoded_json_strings(decoded)))
    errors = []
    for original in tuple(variants):
        try:
            variants.append(decode_text_escapes(original))
        except ValueError:
            errors.append("unusable text escape in " + relative)
    for variant in dict.fromkeys(variants):
        errors.extend(privacy_text_once(rules, relative, variant, domains))
    return list(dict.fromkeys(errors))

RELEASE_FILE_VERSION = re.compile(r"(?:netops-|releases/download/v)(\d+\.\d+\.\d+)[-/]")

def readme_version_errors(text, version):
    errors = ["README does not state release " + version + ": " + marker
              for marker in ("This README describes NetOps " + version + ",", "**Acceptance of " + version + ":**")
              if marker not in text]
    errors += ["README names release files of " + found + ", not " + version
               for found in sorted(set(RELEASE_FILE_VERSION.findall(text))) if found != version]
    return errors
def section(text, heading):
    start = text.find(heading + "\n")
    if start < 0:
        return ""
    end = re.compile(r"^#{1,%d} " % len(heading.split(" ")[0]), re.M).search(text, start + len(heading))
    return text[start:end.start() if end else len(text)]

LIVE_FIRMWARE = re.compile(r"\b(Forti[A-Za-z]+|[A-Z][A-Za-z]+)(?:-[A-Za-z0-9]+)? (\d+(?:\.\d+)+ build\d+)\b")
LIVE_LINE = re.compile(r"^Live verification of NetOps (\S+) on \d{4}-\d{2}-\d{2}: .*$", re.M)

TABLE_CELL_SPLIT = re.compile(r"(?<!\\)\|")

def table_cells(line):
    line = line.strip()
    if len(line) < 2 or not (line.startswith("|") and line.endswith("|")):
        return None
    return [cell.strip() for cell in TABLE_CELL_SPLIT.split(line[1:-1])]

def tested_client_results(clients, version):
    """Result cells of the table under "**Tested for NetOps <version> (<date>)**", or None without that heading."""
    heading = re.search(r"^\*\*Tested for NetOps " + re.escape(version) + r" \(\d{4}-\d{2}-\d{2}\)\*\*[^\n]*$", clients, re.M)
    if not heading:
        return None
    # The table may follow paragraphs of the same subsection (for example a link to the signed reports); the
    # subsection ends at the next heading or at the next bold "**Tested for NetOps ...**" or "**NetOps ...**" label.
    lines = clients[heading.end():].split("\n")
    for index, line in enumerate(lines):
        if line.lstrip().startswith("|"):
            lines = lines[index:]
            break
        if MARKDOWN_HEADING.fullmatch(line) or re.match(r"\*\*(?:Tested for )?NetOps [0-9]", line):
            return []
    else:
        return []
    header = table_cells(lines[0]) if lines else None
    separator = table_cells(lines[1]) if len(lines) > 1 else None
    if (not header or "Result" not in header or not separator or len(separator) != len(header)
            or not all(re.fullmatch(r":?-+:?", cell) for cell in separator)):
        return []
    column = header.index("Result")
    results = []
    for line in lines[2:]:
        cells = table_cells(line)
        if cells is None:
            break
        results.append(cells[column] if column < len(cells) else "")
    return results

# DK1: release texts of the current version state the release as it is. Phrases that promise a future state or call
# it pending are refused in the current version's README, release notes, testing guide and support matrix; sections
# and lines that describe only earlier versions are historical and stay as they were written.
RELEASE_STATE_PHRASES = (
    ("pending", re.compile(r"\bis pending\b|\bpending (?:acceptance|release|publication|signature|results?)\b", re.I)),
    ("will be published", re.compile(r"\bwill be (?:published|added|recorded|released|signed|announced)\b", re.I)),
    ("results will be", re.compile(r"\bresults? will be\b", re.I)),
    ("prepared for release", re.compile(r"\bprepared for (?:the )?release\b", re.I)),
    ("until then", re.compile(r"\buntil then\b", re.I)),
    ("to be added", re.compile(r"\bto be (?:added|published|released|signed|announced)\b", re.I)),
    ("runs on the release candidate", re.compile(r"\bruns (?:once )?on the release candidate\b", re.I)),
    ("before the maintainer signs", re.compile(r"\bbefore the maintainer signs\b", re.I)),
    ("asserts no result", re.compile(r"\basserts no\b", re.I)),
)
RELEASE_STATE_FILES = ("README.md", "docs/testing-1.0.md", "docs/verified-support.md")
PRODUCT_VERSION = re.compile(r"(?<![\d.])1\.0\.[0-9]+(?![\d])")

MARKDOWN_HEADING = re.compile(r" {0,3}(#{1,6}) +(.*?)[ \t]*#*[ \t]*")
MARKDOWN_LIST_ITEM = re.compile(r"[ \t]*(?:[-*+]|[0-9]+[.)])[ \t]+")
MARKDOWN_QUOTE = re.compile(r" {0,3}>")
MARKDOWN_CONTINUATION = re.compile(r"[ \t]*(?:>[ \t]?)*")

def release_text_blocks(text):
    """The blocks of a Markdown text in order: (heading level, 0 for other blocks; heading title; [(number, line)]).

    A heading and a table row are blocks of one line. A paragraph or a list item runs with its continuation lines up to
    a blank line, a heading, a table row, the next list item or the start of a quote.
    """
    blocks, current = [], None
    for number, line in enumerate(text.splitlines(), 1):
        heading = MARKDOWN_HEADING.fullmatch(line)
        if not line.strip():
            current = None
        elif heading:
            blocks.append((len(heading.group(1)), heading.group(2), [(number, line)]))
            current = None
        elif line.lstrip().startswith("|"):
            blocks.append((0, "", [(number, line)]))
            current = None
        elif (current is None or MARKDOWN_LIST_ITEM.match(line)
              or (MARKDOWN_QUOTE.match(line) and not MARKDOWN_QUOTE.match(current[2][0][1]))):
            current = (0, "", [(number, line)])
            blocks.append(current)
        else:
            current[2].append((number, line))
    return blocks

# A dated post-release update of a release text (as in the release notes of 1.0.13): a heading
# "Post-release update (YYYY-MM-DD)", the statement that the text above is the release text as tagged and that this
# section applies where the two differ, and labelled paragraphs such as "**Acceptance result.** ...".
ADDENDUM_HEADING = re.compile(r"Post-release update \([0-9]{4}-[0-9]{2}-[0-9]{2}\)")
ADDENDUM_STATEMENT = re.compile(r"\bThe text above is the release text as tagged\b.*\bthis section applies\b", re.I)
ADDENDUM_LABEL = re.compile(r"\*\*([^*]+?)\.?\*\*")
ADDENDUM_RESULT = re.compile(
    rf"({PRODUCT_VERSION.pattern})(?:(?!{PRODUCT_VERSION.pattern}|[;!?]|\.(?:\s|$)).)*?"
    r"\b(?:passed|failed|PASS|FAIL)\b"
)

def section_end(blocks, index):
    """The index after the last block of the section that the heading block at `index` opens."""
    level = blocks[index][0]
    return next((after for after in range(index + 1, len(blocks)) if 0 < blocks[after][0] <= level), len(blocks))

def replaced_sections(blocks, version):
    """Indexes of the blocks of the original sections that a valid dated post-release update replaces.

    The update is valid when it states that the text above is the release text as tagged and that it applies where
    the two differ. A labelled paragraph must name the version before its result in the same clause, with no
    intervening version or release-state phrase. It replaces the nearest matching heading in the tagged text
    before the first dated update ("**Acceptance result.**" replaces "## Acceptance").
    """
    replaced = set()
    tagged_end = len(blocks)
    for index, (level, title, _) in enumerate(blocks):
        if not level or not ADDENDUM_HEADING.fullmatch(title):
            continue
        tagged_end = min(tagged_end, index)
        update = range(index + 1, section_end(blocks, index))
        texts = [block_text(blocks[inner][2])[0] for inner in update]
        if not any(ADDENDUM_STATEMENT.search(text) for text in texts):
            continue
        for text in texts:
            label = ADDENDUM_LABEL.match(text)
            if (not label or version not in ADDENDUM_RESULT.findall(text[label.end():])
                    or any(pattern.search(text) for _, pattern in RELEASE_STATE_PHRASES)):
                continue
            label_text = label.group(1).strip().lower()
            for above in range(tagged_end - 1, -1, -1):
                heading = blocks[above][1].strip().lower()
                if blocks[above][0] and heading and (label_text == heading or label_text.startswith(heading + " ")):
                    replaced.update(range(above, min(section_end(blocks, above), tagged_end)))
                    break
    return replaced

def block_text(lines):
    """The text of a block on one line and the offset at which each of its lines starts there."""
    parts, starts, offset = [], [], 0
    for index, (_, line) in enumerate(lines):
        part = line.strip() if index == 0 else line[MARKDOWN_CONTINUATION.match(line).end():].strip()
        starts.append(offset)
        parts.append(part)
        offset += len(part) + 1
    return " ".join(parts), starts

def release_state_errors(relative, text, version):
    """Paragraphs, list items and table rows about the current version that describe its release as pending or
    future (DK1).

    The whole release notes of the version are current. Elsewhere a block is current if it or its section names the
    version; the section is the nearest heading up the heading hierarchy that names a version, so a subheading without
    a version stays in the section of its parent. In README, a block that names no version in a section that names
    none is current as well (README describes one release). A finding names the line where the phrase starts.

    An original section that a valid dated post-release update replaces (replaced_sections) is the release text as
    tagged: it is historical. The update itself is checked like any other text.
    """
    whole = relative == "release/notes-" + version + ".md"
    readme = relative == "README.md"
    sections = []  # (level, versions) of the headings above the block, outermost first
    found = []
    blocks = release_text_blocks(text)
    historical = replaced_sections(blocks, version)
    for index, (level, _, lines) in enumerate(blocks):
        joined, starts = block_text(lines)
        versions = set(PRODUCT_VERSION.findall(joined))
        if level:
            while sections and sections[-1][0] >= level:
                sections.pop()
            sections.append((level, versions))
        context = next((named for _, named in reversed(sections) if named), set())
        current = whole or version in versions or version in context or (readme and not versions and not context)
        if not current or index in historical:
            continue
        for index, (label, pattern) in enumerate(RELEASE_STATE_PHRASES):
            for match in pattern.finditer(joined):
                line = max(position for position, start in enumerate(starts) if start <= match.start())
                found.append((lines[line][0], index, label))
    return [ReportedFinding(f"{relative}:{number}: {RELEASE_STATE} ({label}) about NetOps {version}")
            for number, _, label in sorted(dict.fromkeys(found))]

def release_state_text_errors(root, version):
    errors = []
    for relative in (*RELEASE_STATE_FILES, "release/notes-" + version + ".md"):
        path = root / relative
        if path.is_file():
            errors += release_state_errors(relative, path.read_text(encoding="utf-8"), version)
    return errors

def signed_reports_line(line, version):
    """The permanent README statement before results are tabulated: the client results are the signed reports.

    `**NetOps <version>:** ...` that names the signed acceptance reports and `netops-<version>-SHA256SUMS`, without
    a phrase of RELEASE_STATE_PHRASES. It stays true before and after the release.
    """
    return (line.startswith(("**NetOps " + version + ":** ", "**Acceptance of " + version + ":** "))
            and re.search(r"\bsigned\b", line) is not None
            and re.search(r"\bacceptance reports?\b", line) is not None
            and ("netops-" + version + "-SHA256SUMS") in line
            and not any(pattern.search(line) for _, pattern in RELEASE_STATE_PHRASES))

def client_acceptance_errors(clients, version, notes_exist=True):
    """Client acceptance of the version in README "Tested MCP clients" (release runs only).

    Accepted: a result table under "**Tested for NetOps <version> (<date>)**" with a PASS or FAIL result, or the
    permanent statement of signed_reports_line. The former pending-acceptance line is release-state text (DK1).
    `notes_exist` is kept for callers of the earlier signature; the pending line is no longer accepted with notes.
    """
    results = tested_client_results(clients, version)
    tested = results is not None
    deferred = ("**NetOps " + version + ":** client acceptance with Codex CLI and Claude Code is pending. "
                "It runs on the release candidate image before the maintainer signs the release checksum list. "
                "The results will be published in the [release notes](release/notes-" + version + ".md#acceptance).")
    lines = clients.splitlines()
    pending = deferred in lines
    signed = any(signed_reports_line(line, version) for line in lines)
    if tested and pending:
        return ["README claims and defers client results of " + version + ": Tested MCP clients has both a result table and the pending-acceptance line"]
    if tested:
        if any(re.match(r"(PASS|FAIL)\b", result) for result in results):
            return []
        return ["README Tested MCP clients for " + version + " has no client result"]
    if signed:
        return []
    if pending:
        return [ReportedFinding(RELEASE_STATE + " (pending) about NetOps " + version + ": README Tested MCP clients defers the client results to the release; state the result table or the signed acceptance reports")]
    return ["README Tested MCP clients has neither a result table for NetOps " + version + " nor the statement that the signed acceptance reports of NetOps " + version + " hold the client results"]

def support_errors(readme, verified, version, notes_exist=False):
    legacy_devices = section(readme, "## Supported devices and firmware")
    supported = legacy_devices or section(readme, "## Supported platforms")
    evidence_doc = legacy_devices or verified
    evidence_path = "README" if legacy_devices else "docs/verified-support.md"
    measurements = list(LIVE_LINE.finditer(evidence_doc))
    lines = [line for line in measurements if line.group(1) == version]
    evidence_version = version
    errors = []
    if re.fullmatch(r"1\.0\.[1-9][0-9]*", version):
        # Historical results keep the date and scope of the newest measured release.
        # Only the direct predecessor can supply a carry-forward claim.
        series, patch = version.rsplit(".", 1)
        current = int(patch)
        direct = f"{series}.{current - 1}"
        document_lines = evidence_doc.splitlines()
        prefix = f"NetOps {version} carries forward the device verification of NetOps "
        claims = [line for line in document_lines if line.startswith(prefix)]
        if claims:
            expected = f"{prefix}{direct}."
            if any(line != expected and not line.startswith(expected + " ") for line in claims):
                errors.append(f"{evidence_path} can carry forward device verification only from NetOps {direct}")
            elif not lines:
                evidence_version = direct
        elif not lines:
            dated = (int(line.group(1).rsplit(".", 1)[1]) for line in measurements
                     if re.fullmatch(r"1\.0\.[0-9]+", line.group(1)))
            previous = max((n for n in dated if n < current), default=None)
            historical_reference = (
                f"The NetOps {series}.{previous} device verification results apply to that release and to the documented "
                f"firmware builds and operations. Live device verification of NetOps {version} is unconfirmed."
            )
            if previous is not None and historical_reference in document_lines:
                evidence_version = f"{series}.{previous}"
        if evidence_version != version:
            lines = [line for line in measurements if line.group(1) == evidence_version]
    if not lines:
        errors.append(evidence_path + " has no live verification of NetOps " + version)
    rows = {row.split("|")[1].strip(): row for row in supported.splitlines() if row.startswith("| ")}
    for line in lines:
        pairs = LIVE_FIRMWARE.findall(line.group(0))
        if len(pairs) != len(re.findall(r"\bbuild\d+\b", line.group(0))):
            errors.append(evidence_path + " live verification names a build without its platform and firmware version")
        errors += [evidence_path + " live verification names " + platform + " " + firmware + " outside the README platform table"
                   for platform, firmware in pairs if not re.search(r"(?<![\w.])" + re.escape(firmware) + r"\b", rows.get(platform, ""))]
    if "NetOps " + evidence_version not in verified:
        errors.append("docs/verified-support.md does not name NetOps " + evidence_version)
    if legacy_devices:
        errors += client_acceptance_errors(section(readme, "#### Tested MCP clients"), version, notes_exist)
    elif not any(signed_reports_line(line, version) for line in section(readme, "## Verification and release").splitlines()):
        errors.append("README verification must name the signed client acceptance reports of NetOps " + version)
    return errors


def generated_support_errors(root):
    path = Path(__file__).with_name("support_matrix.py")
    spec = importlib.util.spec_from_file_location("support_matrix", path)
    matrix = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(matrix)
    findings = matrix.Findings()
    try:
        data = matrix.load_evidence(root / "release/support-evidence.json")
        matrix.check_copies(root, data, findings)
    except matrix.EvidenceError as error:
        return [str(error)]
    errors = [message for _, message in findings]
    # The README roles must follow the evidence and the platform registries of the code, not only the data file.
    roles = matrix.Findings()
    try:
        matrix.check_device_roles(root, data, roles)
    except (matrix.EvidenceError, OSError, SyntaxError, UnicodeError) as error:
        return errors + ["support overview roles cannot be checked: " + str(error)]
    return errors + [message for _, message in roles]


CANDIDATE_BRANCH = re.compile(r"release/[^\s\"']*-candidate")

def workflow_branch_errors(texts, version):
    expected = "release/" + version + "-candidate"
    push = re.search(r"^on:\n  push:\n(.*?)(?=^ {0,2}\w|\Z)", texts["ci.yml"], re.MULTILINE | re.DOTALL)
    errors = []
    if push is None or push[1] != '    branches:\n      - "**"\n    tags:\n      - "**"\n':
        errors.append("ci.yml must run on pushes to all branches and tags")
    for name in ("candidate.yml", "codeql.yml"):
        for found in sorted(set(CANDIDATE_BRANCH.findall(texts[name])) or {"(none)"}):
            if found != expected:
                errors.append(name + " names candidate branch " + found + ", not " + expected)
    return errors

class SourceTreeError(Exception):
    """The root is neither a usable git checkout nor an export; the message says which and why."""

def source_files(root):
    """(relative paths, mode) - the tracked files of a git checkout ("git"), or every file under an export ("export").

    A directory is an export when it is not the top level of a git work tree and has no `.git`. A `.git` that git
    cannot read (for example an unsafe owner) is an error rather than a silent export scan.
    """
    root = Path(root)
    try:
        top = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"], capture_output=True)
    except OSError:
        top = None
    if top is not None and top.returncode == 0 and top.stdout.strip():
        toplevel = Path(top.stdout.decode(errors="surrogateescape").strip())
        if toplevel.resolve() == root.resolve():
            proc = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True)
            if proc.returncode != 0:
                raise SourceTreeError("git ls-files failed in " + str(root) + ": " + first_line(proc.stderr))
            return proc.stdout.decode(errors="surrogateescape").split(chr(0))[:-1], "git"
    if (root / ".git").exists():
        reason = first_line(top.stderr) if top is not None else "git is not installed"
        raise SourceTreeError(str(root) + " has .git but git cannot list its files (" + reason + "); run the gate in a "
                              "readable checkout, or in an export without .git")
    if not root.is_dir():
        raise SourceTreeError(str(root) + " is not a directory")
    names = []
    for directory, subdirectories, files in os.walk(root):
        base = Path(directory).relative_to(root)
        for name in list(subdirectories):
            if (Path(directory) / name).is_symlink():
                names.append((base / name).as_posix())
                subdirectories.remove(name)
        subdirectories.sort()
        names += [(base / name).as_posix() for name in files]
    return sorted(names), "export"

def first_line(stderr):
    text = stderr.decode(errors="replace").strip() if stderr else ""
    return text.splitlines()[0] if text else "no message"

def reported_finding(error):
    """A finding of the checks that report before the release freeze, by the class it was given when it was made."""
    return isinstance(error, ReportedFinding)

# Helper packages whose public tools are published only with their implementation: the shipped build never
# carries a placeholder that raises NotImplementedError, and the wheel lists every one of them.
HELPER_TOOL_PACKAGES = ("history", "backup", "topology", "clients")


def helper_package_errors(root):
    errors = []
    packages = tomllib.loads((root / "pyproject.toml").read_text())["tool"]["setuptools"]["packages"]
    if isinstance(packages, dict):
        packages = packages["find"]["include"]
    base = root / "components/netops-helper/src/netops_helper"
    for name in HELPER_TOOL_PACKAGES:
        directory = base / name
        listed = "netops_helper." + name in packages
        if not (directory / "__init__.py").is_file():
            continue  # a listed but missing package already fails the wheel build and the selftest import
        if not listed:
            errors.append("Helper tool package is not in the wheel: netops_helper." + name)
        for path in sorted(directory.rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Name) and node.id == "NotImplementedError":
                    errors.append("placeholder NotImplementedError in shipped Helper package: "
                                  + str(path.relative_to(root)))
                    break
    return errors


def vendor_checker():
    # Load the checker from the release tooling even when checking another export.
    path = Path(__file__).resolve().with_name("check_vendor_logic.py")
    spec = importlib.util.spec_from_file_location("check_vendor_logic", path)
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    return checker


vendor_logic = vendor_checker()


def import_boundary_errors(root):
    gates = vendor_logic.load_boundaries()
    results = gates.check(root / "components/netops-core")
    errors = []
    for detail in results["core_stdlib"]:
        if detail.endswith("outside the standard library: netops"):
            errors.append("Core may import only the shared product version")
        else:
            errors.append("unexpected Core dependency in " + detail)
    return errors + results["roles"] + results["runtime"]


def check(root, release=False, until_freeze=False, private_names=None, reports=None):
    """Blocking findings of the source gate.

    Task markers (A1.8) and release-state text (DK1) block a release run. Outside a release run, and in a release run
    with until_freeze=True (the integrations before the freeze), they are appended to `reports` instead.
    """
    rules = legacy(root)
    names, _ = source_files(root)
    errors = []
    for relative in names:
        path = root / relative
        if path.is_symlink() or not path.is_file():
            errors.append("tracked path is not a single regular file: " + relative)
            continue
        privacy_checked = path.suffix.lower() in rules.TEXT_SUFFIXES | {".ps1", ".psm1", ".example"}
        try:
            raw = path.read_bytes()
            # Unknown extensions and binaries can still contain readable identifiers.
            # Keep the existing UTF-8 requirement for files covered by the privacy rules.
            text = raw.decode("utf-8", errors="replace")
            errors.extend(lab_identifier_errors(relative, text, private_names, release))
            errors.extend(task_marker_errors(relative, text, release))
            if not privacy_checked:
                continue
            text = raw.decode("utf-8")
            if chr(0) in text:
                errors.append("NUL in text: " + relative)
            errors.extend(privacy_text(rules, relative, text))
        except (OSError, UnicodeError):
            errors.append("unreadable tracked text: " + relative)
    project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    version = project["version"]
    if not re.fullmatch(r"1\.0\.[0-9]+", version):
        errors.append("product version must be 1.0.x")
    product_tree = ast.parse((root / "src/netops/__init__.py").read_text())
    product_versions = [node.value.value for node in product_tree.body if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and any(isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets)]
    if product_versions != [version]:
        errors.append("installed product version differs from project metadata")
    readme_text = (root / "README.md").read_text(encoding="utf-8")
    errors.extend(readme_version_errors(readme_text, version))
    if release:
        errors.extend(support_errors(readme_text, (root / "docs/verified-support.md").read_text(encoding="utf-8"), version,
                                       (root / "release" / ("notes-" + version + ".md")).is_file()))
        errors.extend(generated_support_errors(root))
        errors.extend(release_state_text_errors(root, version))
    errors.extend(helper_package_errors(root))
    errors.extend(workflow_branch_errors({name: (root / ".github/workflows" / name).read_text(encoding="utf-8")
                                          for name in ("ci.yml", "candidate.yml", "codeql.yml")}, version))
    for role in ("core", "helper", "auditor", "admin"):
        component = root / "components" / ("netops-" + role)
        metadata = tomllib.loads((component / "pyproject.toml").read_text())
        engine = metadata.get("tool", {}).get("netops-engine", {})
        if "project" in metadata or "build-system" in metadata or engine != {"name": "netops-" + role, "distribution": "netops", "release": "shared-root-version"}:
            errors.append("component must declare only its shared engine identity: " + role)
        module = ast.parse((component / "src" / ("netops_" + role) / "__init__.py").read_text())
        if not any(isinstance(node, ast.ImportFrom) and node.module == "netops" and any(alias.name == "__version__" for alias in node.names) for node in module.body):
            errors.append("component does not import product version: " + role)
    errors.extend(import_boundary_errors(root))
    errors.extend(vendor_logic.check(root, components_checked=True, final=release and not until_freeze))
    if release and not until_freeze:
        return errors
    if reports is not None:
        reports.extend(error for error in errors if reported_finding(error))
    return [error for error in errors if not reported_finding(error)]

def main():
    parser = argparse.ArgumentParser(description="Source gate: privacy, lab identifiers, task markers, versions and release texts")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--release", action="store_true",
                        help="also check the release texts of the current version; task markers and release-state text block")
    parser.add_argument("--until-freeze", action="store_true",
                        help="with --release: report task markers and release-state text without failing (integrations before the freeze)")
    parser.add_argument("--private-names", metavar="FILE",
                        help="non-public list of concrete lab names (`<kind><TAB><name>` per line) kept outside the product")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    try:
        private_names = load_private_names(args.private_names) if args.private_names else None
        _, mode = source_files(root)
        reports = []
        errors = check(root, args.release, args.until_freeze, private_names, reports)
    except (OSError, ValueError, SourceTreeError) as error:
        print("source gate cannot run: " + str(error))
        print("source_gate=FAIL")
        return 2
    print("source_tree=" + mode)
    for report in reports:
        print("REPORT " + report)
    for error in errors:
        print(error)
    print("source_gate_reported=" + str(len(reports)))
    print("source_gate=" + ("FAIL" if errors else "PASS"))
    return 1 if errors else 0

if __name__ == "__main__":
    sys.exit(main())
