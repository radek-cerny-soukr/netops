#!/usr/bin/env python3
"""Release documentation gate: upgrade instruction, released notes and the candidate date.

Checks one tree (the working tree or --ref) of version X.Y.Z against the release tags of the repository:

upgrade-instruction  README.md, docs/quickstart-1.0.md and release/notes-X.Y.Z.md give the same Admin
                     re-enrollment instruction. Imports from 1.0.22 always require a fresh enrollment.
                     For earlier upgrades the instruction agrees with
                     enrollment_diff recomputed from the previous tag and the checked tree (re-enroll required:
                     every document says so; not required: none says so). An unknown effect on an enrollment
                     fails: neither instruction is proven until the snapshot and the report are renewed.
enrollment-report    with --enrollment: the enrollment_diff result was computed from the same binding inputs
                     (fingerprints of both sides) and gives the same verdict as the recomputation. A result whose
                     re_enroll and re_enroll_state contradict each other is unreadable input.
notes-immutable      release/notes-<V>.md of every retained tagged version V exists and is byte-identical with its approved
                     base, the tag vV or, for notes edited before this gate, the redacted content recorded in
                     LEGACY_NOTES; only appended dated sections "## Post-release update (YYYY-MM-DD)" are allowed.
changelog-released   the CHANGELOG.md and docs/changelog-archive.md sections of every released version are
                     byte-identical with their approved base: RELEASED_CHANGELOG (main 208c8b13 with the dated
                     post-release addendum of 1.0.13) or, for later releases, the sections of their tag.
changelog-date       with --source-date-epoch: the CHANGELOG heading of X.Y.Z carries the UTC date of the
                     candidate's SOURCE_DATE_EPOCH.

Until the freeze the gate reports (rc 0 also on FAIL); with --enforce a FAIL gives rc 1. rc 2 = unreadable input.
Placeholder texts (DK1) are checked by check_source.py and placeholder_gate.py, not here.
"""
import argparse
import hashlib
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import enrollment_diff  # noqa: E402
from git_tree import Tree, git, previous_version, release_tags, version_key  # noqa: E402

README = "README.md"
QUICKSTART = "docs/quickstart-1.0.md"
CHANGELOG = "CHANGELOG.md"
CHANGELOG_FILES = (CHANGELOG, "docs/changelog-archive.md")
NOTES = "release/notes-%s.md"
POST_RELEASE = re.compile(r"## Post-release update \((\d{4}-\d{2}-\d{2})\)\n")
# Released notes changed after their tag before this gate existed (state of main 208c8b13, the 1.0.14 base):
# SHA-256 of the accepted content. Any other change must be an appended post-release section.
LEGACY_NOTES = {
    "1.0.5": "e5757c99e8512c1c964c346fc927bfad61eec00ddb9ef3700ed1b9645ff533d7",
    "1.0.6": "540a98eacee660d2fd4635a7f3d1a5fe6fc382f706e539d8d8caa354ab1a97ec",
    "1.0.7": "aca920c04e68d36790e9ddc3d6cce6846e6949ca3ba7df78aa96a07f72b574b7",
    "1.0.8": "99d0cd9ef4624c8f3419bb8928b7e9ea4e93475e1ae333d4cc30b707f8d3cc44",
    "1.0.9": "9c580171a58d701a6c4f26bda2402e267c8e7a2ffc4bcd85712b4cc896ebc571",
    "1.0.10": "d4cf1ce345565ad1e81a46f1195441a48149f5de2ba429c179bee355c3254ba1",
    "1.0.11": "11dd78fc285442b5fafa7e6d970e5e89920204d0eb35bf19e71be2429b4569c9",
    "1.0.12": "5887ac144c231b3f8281e84a1928750fad6149ad4b64fd7b005288ee9947d8cc",
}
# Approved CHANGELOG sections of the released versions (changelog_sections, SHA-256): main 208c8b13 with the
# dated post-release correction of 1.0.13 from 30d65bfd. A correction of a released section belongs in an erratum.
RELEASED_CHANGELOG = {
    "1.0.0": ("b79e3e0206ace1e4ef48786b1ada7c47f98b42815ab5d87f84acba565a3b7a30",),
    "1.0.1": ("0ee00d712927616d8966742b6d7b597428941a4a0db5d1e8ce06a0eb8be99abb",),
    "1.0.2": ("c5a95f58e959a71a746cd7c80c302f15bf6a66ad26c52b4ee852881ad4f1754a",),
    "1.0.3": ("ba6c2bade657eb53a0dcf7391d40402484e1d26254d179e00d449f57572d1146",),
    "1.0.4": ("cfda9ff53d8e4b22e2c8391e3547a48328151e5e23c5751b112bd8e407ec4843",),
    "1.0.5": ("28829887d8c4da5a8b6aca28f1efb74f97a1ea6cdc71355731aa6520f925259a",),
    "1.0.6": ("65b503184d7233a2ccf36993034779c6ec8dd74a2ccaca3f95d736e197f20837",),
    "1.0.7": ("453f45df14b9e87727197c62cd989bf4315591054b0fe572f663ca8039fe8b72",),
    "1.0.8": ("86a32ac7872a19b49b412cf6af39f753e64fd7c8737e3dce962f567c98870abc",),
    "1.0.9": ("44439c967f24a6e9cae29eab4a3d4a1455d3378b11921a3391f021179acc9289",),
    "1.0.10": ("882dc17b5d556cfe31a229b0be839f2db6424ecba2f2ce82198dd8a61205b32d",),
    "1.0.11": ("29524175460f295a9134dc2669cda9592062d85fd7e756072328760c3c4c50c0",),
    "1.0.12": ("ed3aa8d039f6d9e694c8f1193b25203f824ee294c7c4e68efd68fa8b768886cb",),
    "1.0.13": ("9c7f070c4eb2fa7f0d7a18dfd0c5ae27df5e08fdd304cd029c85834ec73c913d",),
    # Only the transfer link now points to the Upgrade section of the release notes.
    "1.0.25": ("4dc2f3ca0da7c72df068765408032d62f0d0bda552201c40bb7f953401b0e17b",),
}

NOT_REQUIRED = re.compile(
    r"\b(?:do not|don't|never) re-?enroll\b"
    r"|enrollments?\b(?:[^.]|\.(?=\d))*?\b(?:stays?|remains?|are still|is still) valid"
    r"|\bno (?:new )?(?:re-?enrollment|enrollment|`admin enroll`) is (?:required|needed)"
    r"|\bwithout (?:a )?re-?enroll"
    r"|\bdoes not require (?:a new )?(?:re-?enrollment|enrollment|`admin enroll`)"
    r"|\bre-?enroll\w* is not (?:required|needed)", re.IGNORECASE)
REQUIRED = re.compile(
    r"\bre-?enroll\b"
    r"|\b(?:a )?(?:new |fresh )?(?:re-?)?enrollment is required\b"
    r"|`admin enroll`\W+again"
    r"|\bneeds? (?:a new )?`admin enroll`"
    r"|enrollments?\b(?:[^.]|\.(?=\d))*?\b(?:are|is) (?:not valid|invalid)"
    r"|\binvalidates? the (?:binding|enrollment)", re.IGNORECASE)
SENTENCE = re.compile(r"(?<=[.!?:;])\s+(?=[A-Z*`])")


def paragraphs(text):
    """(first line number, text) of Markdown paragraphs; every list item is its own paragraph, code blocks are skipped."""
    block, start, fence = [], 0, None
    for number, line in enumerate(text.splitlines(), 1):
        marker = re.match(r"\s*(```|~~~)", line)
        if fence or marker:
            if block:
                yield start, " ".join(block)
            block = []
            if marker and (fence is None or marker.group(1) == fence):
                fence = None if fence else marker.group(1)
            continue
        item = re.match(r"\s*(?:[-*+]|\d+\.)\s", line)
        if not line.strip() or line.startswith("#") or item:
            if block:
                yield start, " ".join(block)
            block = []
            if line.strip() and not line.startswith("#"):
                block, start = [line[item.end():].strip() if item else line.strip()], number
            continue
        if not block:
            start = number
        block.append(line.strip())
    if block:
        yield start, " ".join(block)


def statements(text, version, previous):
    """Upgrade re-enrollment statements of one document for previous -> version.

    A paragraph that names product versions of the same X.Y series but not `version` describes an older upgrade
    and is ignored; a paragraph about this version that names another source release (`from A`, `made with A`)
    is a stale copy."""
    family = re.escape(version.rsplit(".", 1)[0] + ".")
    versions = re.compile(r"(?<![\w.])(%s\d+)(?!\w|\.\d)" % family)
    sources = re.compile(r"(?:\bfrom|\bmade with|\bof an?|\bonly from)\s+(?:NetOps\s+)?(%s\d+)(?!\w|\.\d)" % family)
    found = []
    for line, paragraph in paragraphs(text):
        named = set(versions.findall(paragraph))
        if named and version not in named:
            continue
        for sentence in SENTENCE.split(paragraph):
            kind = "not-required" if NOT_REQUIRED.search(sentence) else (
                "required" if REQUIRED.search(sentence) else None)
            if kind is None:
                continue
            stale = sorted({s for s in sources.findall(paragraph) if s != previous and s != version})
            found.append({"line": line, "kind": kind, "stale_from": stale, "text": sentence.strip()[:240]})
    return found


def state(found):
    kinds = {item["kind"] for item in found}
    if not kinds:
        return "silent"
    return kinds.pop() if len(kinds) == 1 else "contradictory"


def enrollment_state(diff):
    """yes, no or unknown. A result without re_enroll_state proves only a change."""
    return "yes" if diff["re_enroll"] else diff.get("re_enroll_state", "unknown")


def check_upgrade(tree, version, previous, diff):
    rows = []
    required, unknown = diff["re_enroll"], enrollment_state(diff) == "unknown"
    pair = "%s -> %s" % (previous, version)
    documents = {README: tree.text(README), QUICKSTART: tree.text(QUICKSTART), NOTES % version: tree.text(NOTES % version)}
    states = {}
    for path, text in documents.items():
        if text is None:
            rows.append(("FAIL", "upgrade-instruction", "%s is missing" % path))
            continue
        found = statements(text, version, previous)
        states[path] = (state(found), found)
    where = lambda kind: ", ".join(sorted({"%s:%d" % (p, item["line"]) for p, (_, found) in states.items()
                                          for item in found if item["kind"] == kind})) or "none"
    verdict = "required" if required else "not required"
    reasons = "; ".join(diff.get("reasons") or []) or "binding inputs unchanged"
    for path, (current, found) in states.items():
        for item in found:
            if item["stale_from"]:
                rows.append(("FAIL", "upgrade-instruction", "%s:%d names the upgrade from %s, but %s follows %s: %s" % (
                    path, item["line"], ", ".join(item["stale_from"]), version, previous, item["text"])))
        if current == "contradictory":
            rows.append(("FAIL", "upgrade-instruction", "%s both requires and waives re-enrollment (%s)" % (
                path, ", ".join("%d %s" % (i["line"], i["kind"]) for i in found))))
        elif required and current != "required":
            rows.append(("FAIL", "upgrade-instruction",
                         "%s is %s about re-enrollment, but the upgrade %s requires `admin enroll` (%s); "
                         "the instruction is given at %s" % (path, current if current == "silent" else "'not required'",
                                                             pair, reasons, where("required"))))
        elif not required and not unknown and current == "required":
            rows.append(("FAIL", "upgrade-instruction",
                         "%s requires re-enrollment, but enrollment_diff %s finds the binding unchanged" % (path, pair)))
    if unknown:
        groups = ", ".join(label for group, label in enrollment_diff.GROUPS.items()
                           if (diff.get("profile_impact") or {}).get(group) is None)
        rows.append(("FAIL", "upgrade-instruction",
                     "%s: the effect on the enrollment is unknown (%s), so no instruction can be confirmed; renew the "
                     "binding snapshot (--write-snapshot) and the report (--output) with the current "
                     "release/enrollment_diff.py" % (pair, groups)))
    if not any(r[0] == "FAIL" for r in rows):
        rows.append(("PASS", "upgrade-instruction", "%s: re-enroll %s in %s (%s)" % (
            pair, verdict, ", ".join(documents), where("required") if required else "no document requires it")))
    return rows


def tag_date(root, tag):
    stamp = git(root, "for-each-ref", "--format=%(creatordate:iso-strict)", "refs/tags/" + tag).strip()
    return datetime.fromisoformat(stamp).astimezone(timezone.utc).date()


def appended_sections(rest, released):
    """None when `rest` consists only of dated post-release sections not older than the release, else a reason."""
    if not rest.startswith("\n"):
        return "text is not appended after a blank line"
    position, previous_day = 1, None
    while position < len(rest):
        match = POST_RELEASE.match(rest, position)
        if not match:
            line = rest[position:].split("\n", 1)[0]
            return "appended text does not start with '## Post-release update (YYYY-MM-DD)': %r" % line[:80]
        try:
            day = date.fromisoformat(match.group(1))
        except ValueError:
            return "invalid post-release date %s" % match.group(1)
        if day < released or (previous_day and day < previous_day):
            return "post-release date %s is before the release (%s) or the previous update" % (day, released)
        previous_day = day
        following = re.search(r"(?m)^#{1,2} ", rest[match.end():])
        end = match.end() + following.start() if following else len(rest)
        if following and not rest.startswith("## Post-release update (", end):
            heading = rest[end:].split("\n", 1)[0]
            return "appended section contains another top-level heading %r" % heading[:80]
        position = end
    return None


def _base_and_rest(current, tagged, legacy):
    """(base label, appended rest) when `current` is its approved base plus appended text, else None."""
    if legacy is None:
        return ("tag", current[len(tagged):]) if tagged is not None and current.startswith(tagged) else None
    for match in re.finditer(rb"\n## Post-release update \(", current):
        if hashlib.sha256(current[:match.start()]).hexdigest() == legacy:
            return "recorded base", current[match.start():]
    return None


def check_notes(tree, root, tags):
    rows = []
    for version in sorted(tags, key=version_key):
        path = NOTES % version
        current = tree.read(path)
        tagged = Tree(root, tags[version]).read(path)
        legacy = LEGACY_NOTES.get(version)
        if tagged is None and version_key(version) >= (1, 0, 22):
            rows.append(("FAIL", "notes-immutable", "%s missing in %s" % (path, tags[version])))
            continue
        if tagged is None and legacy is None:
            if current is not None:
                rows.append(("PASS", "notes-immutable", "%s: not part of tag %s" % (path, tags[version])))
            continue
        if current is None:
            rows.append(("FAIL", "notes-immutable", "%s of the released version %s is missing; released notes are "
                         "never deleted (a correction belongs in an erratum)" % (path, version)))
            continue
        if legacy is None and current == tagged or legacy is not None and hashlib.sha256(current).hexdigest() == legacy:
            if legacy is not None and current != tagged:
                rows.append(("PASS", "notes-immutable", "%s differs from %s by the recorded edit made before this "
                             "gate (accepted content; a correction belongs in an erratum)" % (path, tags[version])))
            continue
        split = _base_and_rest(current, tagged, legacy)
        if split is not None:
            reason = appended_sections(split[1].decode("utf-8", "replace"), tag_date(root, tags[version]))
            if reason is None:
                rows.append(("PASS", "notes-immutable", "%s = %s (%s) plus dated post-release sections" % (
                    path, tags[version], split[0])))
                continue
        elif legacy is not None and current == tagged:
            reason = "it restores the tagged text of %s, which was replaced by the recorded redacted content " \
                     "before this gate (LEGACY_NOTES)" % tags[version]
        elif legacy is not None:
            reason = "the content is not the recorded redacted base (LEGACY_NOTES) or that base plus dated " \
                     "post-release sections"
        else:
            old, new = tagged.decode("utf-8", "replace").splitlines(), current.decode("utf-8", "replace").splitlines()
            line = next((n for n, (a, b) in enumerate(zip(old, new), 1) if a != b), min(len(old), len(new)) + 1)
            reason = "tagged text changed at line %d" % line
        rows.append(("FAIL", "notes-immutable", "%s differs from tag %s: %s" % (path, tags[version], reason)))
    if not any(r[0] == "FAIL" for r in rows):
        rows.append(("PASS", "notes-immutable", "%d tagged release notes unchanged or only extended by dated "
                     "post-release sections" % sum(1 for v in tags if tree.read(NOTES % v) is not None)))
    return rows


def changelog_sections(tree):
    """{version: SHA-256} of the CHANGELOG sections of each version, in CHANGELOG.md and the archive.

    A section runs from its heading '## X.Y.Z ...' to the next '## ' heading; several sections of one version
    (for example '## 1.0.12 - date' and '## 1.0.12 – Lab') are joined in file order. Trailing blank lines do not
    count, so that moving a section into the archive keeps its hash."""
    found = {}
    for path in CHANGELOG_FILES:
        text = tree.text(path) or ""
        headings = list(re.finditer(r"(?m)^## ", text))
        for index, heading in enumerate(headings):
            end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
            match = re.match(r"## (\d+\.\d+\.\d+)(?![\w.])", text[heading.start():])
            if match:
                found.setdefault(match.group(1), []).append(text[heading.start():end].rstrip())
    return {version: hashlib.sha256("\n\n".join(parts).encode("utf-8")).hexdigest() for version, parts in found.items()}


def check_released_changelog(tree, root, tags):
    rows, current = [], changelog_sections(tree)
    checked = 0
    for version in sorted(tags, key=version_key):
        tagged = changelog_sections(Tree(root, tags[version])).get(version)
        if tagged is None:
            continue  # the tag has no section of its own version
        checked += 1
        approved = RELEASED_CHANGELOG.get(version) or (tagged,)
        source = "the approved base (RELEASED_CHANGELOG)" if version in RELEASED_CHANGELOG else "tag " + tags[version]
        if version not in current:
            rows.append(("FAIL", "changelog-released", "the CHANGELOG section of the released version %s is missing "
                         "from %s" % (version, " and ".join(CHANGELOG_FILES))))
        elif current[version] not in approved:
            rows.append(("FAIL", "changelog-released", "the CHANGELOG section of the released version %s differs "
                         "from %s; a correction belongs in an erratum" % (version, source)))
    if not rows:
        rows.append(("PASS", "changelog-released", "%d released CHANGELOG sections equal their approved base" % checked))
    return rows


def check_changelog(tree, version, epoch):
    expected = datetime.fromtimestamp(epoch, timezone.utc).date().isoformat()
    text = tree.text(CHANGELOG) or ""
    dates = re.findall(r"(?m)^## %s - (\S+)\s*$" % re.escape(version), text)
    if len(dates) != 1:
        return [("FAIL", "changelog-date", "%s needs exactly one heading '## %s - YYYY-MM-DD', found %d" % (
            CHANGELOG, version, len(dates)))]
    if dates[0] != expected:
        return [("FAIL", "changelog-date", "%s dates %s %s, but the candidate SOURCE_DATE_EPOCH %d is %s (UTC)" % (
            CHANGELOG, version, dates[0], epoch, expected))]
    return [("PASS", "changelog-date", "%s %s = candidate date %s (UTC)" % (CHANGELOG, version, expected))]


def load_diff(path, previous, version):
    diff = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(diff, dict) or diff.get("schema") != enrollment_diff.RESULT_SCHEMA \
            or not isinstance(diff.get("re_enroll"), bool):
        raise ValueError("%s is not an enrollment_diff result" % path)
    named = (diff.get("from", {}).get("version"), diff.get("to", {}).get("version"))
    if named != (previous, version):
        raise ValueError("%s compares %s -> %s, not %s -> %s" % (path, named[0], named[1], previous, version))
    # A result of an older enrollment_diff has no re_enroll_state (enrollment_state).
    if "re_enroll_state" in diff:
        given = diff["re_enroll_state"]
        if given not in ("yes", "no", "unknown") or (given == "yes") != diff["re_enroll"]:
            raise ValueError("%s contradicts itself: re_enroll=%s, re_enroll_state=%s" % (
                path, json.dumps(diff["re_enroll"]), json.dumps(given)))
    return diff


def check_report(report, computed):
    """The enrollment_diff result given with --enrollment must come from the same binding inputs."""
    pair = "%s -> %s" % (computed["from"].get("version"), computed["to"].get("version"))
    problems = []
    for side in ("from", "to"):
        given = (report.get(side) or {}).get("binding")
        if given != computed[side]["binding"]:
            problems.append("the %s fingerprint %s is not the recomputed %s of %s" % (
                side, given or "(missing)", computed[side]["binding"], computed[side].get("ref")))
    if report["re_enroll"] != computed["re_enroll"] or enrollment_state(report) != enrollment_state(computed):
        problems.append("it says re-enroll=%s, the recomputation re-enroll=%s" % (
            enrollment_state(report), enrollment_state(computed)))
    if problems:
        return [("FAIL", "enrollment-report", "the enrollment_diff result for %s was computed from other binding "
                 "inputs: %s; rerun enrollment_diff on the checked tree" % (pair, "; ".join(problems)))]
    return [("PASS", "enrollment-report", "the enrollment_diff result for %s matches the recomputed binding" % pair)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]), help="Git repository with release tags")
    parser.add_argument("--ref", help="check this revision instead of the working tree")
    parser.add_argument("--version", help="version of the checked tree (default: pyproject.toml)")
    parser.add_argument("--previous", help="previous release (default: the highest older release tag)")
    parser.add_argument("--enrollment", help="enrollment_diff --output result to verify against the recomputation")
    parser.add_argument("--source-date-epoch", type=int, help="candidate SOURCE_DATE_EPOCH for the CHANGELOG date")
    parser.add_argument("--enforce", action="store_true", help="blocking mode from the freeze: rc 1 on FAIL")
    args = parser.parse_args(argv)
    try:
        tree = Tree(args.root, args.ref)
        version = args.version or tree.version()
        version_key(version or "")
        tags = release_tags(args.root)
        transfer = version_key(version) >= (1, 0, 23)
        if transfer:
            # Older local tags may remain after the public history was shortened.
            tags = {v: tag for v, tag in tags.items() if version_key(v) >= (1, 0, 22)}
            if args.enrollment:
                raise ValueError("an enrollment comparison cannot authorize a transfer")
            if "1.0.22" not in tags or (version == "1.0.23" and args.previous not in (None, "1.0.22")):
                raise ValueError("transfer requires the release tag v1.0.22. Run git fetch --tags")
        previous = args.previous or previous_version(args.root, version)
        if previous is None or previous not in tags:
            raise ValueError("no release tag for the previous version %s. Run git fetch --tags" % previous)
        if transfer:
            diff = {"re_enroll": True, "reasons": ["import does not transfer Admin enrollment"]}
            rows = []
        else:
            report = load_diff(args.enrollment, previous, version) if args.enrollment else None
            diff = enrollment_diff.compare(enrollment_diff.snapshot(Tree(args.root, tags[previous])),
                                           enrollment_diff.snapshot(tree))
            rows = check_report(report, diff) if report is not None else []
        rows += check_upgrade(tree, version, previous, diff)
        rows += check_notes(tree, args.root, tags)
        rows += check_released_changelog(tree, args.root, tags)
        if args.source_date_epoch is not None:
            rows += check_changelog(tree, version, args.source_date_epoch)
    except (OSError, ValueError, SyntaxError) as error:
        print("docs_gate=ERROR %s: %s" % (type(error).__name__, error))
        return 2
    for status, check, detail in rows:
        print("docs_gate: %s %s %s" % (status, check, detail))
    failed = any(status == "FAIL" for status, _, _ in rows)
    mode = "enforce" if args.enforce else "report"
    print("docs_gate=%s version=%s previous=%s tree=%s mode=%s" % (
        "FAIL" if failed else "PASS", version, previous, tree.label, mode))
    return 1 if failed and args.enforce else 0


if __name__ == "__main__":
    sys.exit(main())
