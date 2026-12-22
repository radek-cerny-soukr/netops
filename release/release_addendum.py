#!/usr/bin/env python3
"""Write the acceptance addendum of a GitHub release from the signed acceptance reports.

The addendum is appended to the release body taken from the release notes, so the notes and the README of the
candidate stay unchanged after the acceptance. Every statement comes from a field of a report covered by the
signed checksum list: client names and versions, results, the candidate commit and image index digest, and client run dates.
Starting with 1.0.15, each client report must carry its own valid UTC calendar date (`date`, YYYY-MM-DD), shown in
the addendum. For earlier releases, both reports may omit their run dates, in which case the addendum states the day
the release checksum list was signed, read from the transparency log time of its Sigstore bundle.

Before it writes anything the tool copies the input assets into a private temporary directory and runs the full report gate (`report_gate.py --acceptance`:
privacy, the acceptance and release manifests, the checksum list, client check sets, blind installation fields and
image probes) and verifies the Sigstore bundle of the checksum list with cosign and the signing identity of
quickstart step 5 (from 1.0.22 the release signing workflow on the release tag, up to 1.0.21 the maintainer's GitHub account). Any finding is a failure and no addendum is written. The result of each report is its verified
overall result; the number of passed checks is a separate column. When a report did not pass, the addendum says so
and the tool exits with 1.

    release_addendum.py DIR                  print the addendum
    release_addendum.py DIR --output FILE    write it
    release_addendum.py DIR --check FILE     exit 1 unless FILE is exactly the addendum of DIR and every report passed
    --cosign PATH                            cosign program (default: cosign from PATH)
    --historical                             the published 1.0.13 set, pinned by the SHA-256 of its acceptance
                                             manifest: signed before the structured blind installation fields and
                                             the image probe reports were required
"""
import argparse
import datetime
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

import report_gate

CLIENT_ORDER = ("codex-cli-e2e", "claude-code-e2e")
UNSAFE = re.compile(r"[\x00-\x1f\x7f`<>]")
# The signing identity of the checksum list, as in the cosign command of quickstart step 5. From 1.0.22 the release
# signing workflow signs on the release tag (keyless, GitHub Actions OIDC); up to 1.0.21 the maintainer's GitHub account.
WORKFLOW_SIGNING_FROM = (1, 0, 22)
WORKFLOW_IDENTITY = "https://github.com/radek-cerny-soukr/netops/.github/workflows/release.yml@refs/tags/v%s"
WORKFLOW_ISSUER = "https://token.actions.githubusercontent.com"
MAINTAINER_IDENTITY = "325383355+radek-cerny-soukr@users.noreply.github.com"
MAINTAINER_ISSUER = "https://github.com/login/oauth"
# Published acceptance sets that precede the 1.0.14 contract, pinned by the SHA-256 of their acceptance manifest.
HISTORICAL_SETS = {"1.0.13": "6acc736efa64fbdf3d72e1c6193fe34ec43f23c42dfe4c8f8d64afd5d4f97cc4"}


class AddendumError(Exception):
    pass


class GateRefused(AddendumError):
    def __init__(self, lines):
        super().__init__("the report gate refused the acceptance set (%d findings)" % len(lines))
        self.lines = lines


def cell(value):
    if not isinstance(value, str) or UNSAFE.search(value):
        raise AddendumError("a report value cannot be quoted in the addendum")
    return value.replace("|", "\\|")


def workflow_signed(version):
    match = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)", version if isinstance(version, str) else "")
    return match is not None and tuple(int(part) for part in match.groups()) >= WORKFLOW_SIGNING_FROM


def signer(version):
    """(certificate identity, OIDC issuer) of the signature of the checksum list of version."""
    if workflow_signed(version):
        return WORKFLOW_IDENTITY % version, WORKFLOW_ISSUER
    return MAINTAINER_IDENTITY, MAINTAINER_ISSUER


def verify_signature(directory, version, cosign):
    """cosign verify-blob of the checksum list with the signing identity of the version; the bundle is required."""
    sums = os.path.join(directory, "netops-%s-SHA256SUMS" % version)
    bundle = sums + ".sigstore.json"
    if not os.path.isfile(bundle):
        raise AddendumError("missing Sigstore bundle " + os.path.basename(bundle))
    identity, issuer = signer(version)
    command = [cosign, "verify-blob", "--bundle", bundle, "--certificate-identity", identity,
               "--certificate-oidc-issuer", issuer, sums]
    try:
        proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    except FileNotFoundError:
        raise AddendumError("cosign not found; the signature of the checksum list cannot be verified")
    except subprocess.TimeoutExpired:
        raise AddendumError("cosign did not finish; the signature of the checksum list is not verified")
    if proc.returncode != 0:
        raise AddendumError("the signature of %s is not verified (cosign exit %d)" % (os.path.basename(sums), proc.returncode))


def signing_date(directory, version):
    name = "netops-%s-SHA256SUMS.sigstore.json" % version
    try:
        bundle = report_gate.read_json(os.path.join(directory, name))
        entries = bundle["verificationMaterial"]["tlogEntries"]
        times = {int(entry["integratedTime"]) for entry in entries}
    except (OSError, ValueError, KeyError, TypeError):
        raise AddendumError("no run date in the client reports and no readable transparency log time in " + name)
    if len(times) != 1:
        raise AddendumError(name + " must hold exactly one transparency log time")
    return datetime.datetime.fromtimestamp(times.pop(), datetime.timezone.utc).strftime("%Y-%m-%d")


def detail(row, report):
    parts = []
    if isinstance(report.get("from_version"), str):
        parts.append("from " + cell(report["from_version"]))
    host = report.get("host")
    if report_gate.BLIND_INSTALL_ROW.fullmatch(row) and isinstance(host, dict) \
            and all(report_gate.nonempty(host.get(key)) for key in ("os", "os_version", "architecture", "docker_mode")):
        parts.append("%s %s %s, %s Docker" % tuple(cell(str(host.get(key))) for key in ("os", "os_version", "architecture", "docker_mode")))
    if report_gate.PROBE_ROW.fullmatch(row) and report_gate.nonempty(report_gate.field(report, "python.version")) \
            and report_gate.nonempty(report_gate.field(report, "openssl.version")):
        parts.append("Python %s, %s" % (cell(str(report_gate.field(report, "python.version"))), cell(str(report_gate.field(report, "openssl.version")))))
    counts = report.get("counts")
    if isinstance(counts, dict) and counts and all(report_gate.integer(value) for value in counts.values()):
        parts.append(", ".join("%d %s" % (value, cell(key)) for key, value in sorted(counts.items())))
    return "; ".join(parts)


def copy_assets(directory, snapshot):
    """Read each source asset once into the private directory used by validation and cosign."""
    def open_asset(path, flags):
        return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

    for name in sorted(os.listdir(directory)):
        if not report_gate.ASSET_NAME.fullmatch(name):
            raise GateRefused(["FAIL unexpected file name (not a release asset name)"])
        path = os.path.join(directory, name)
        try:
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode):
                raise GateRefused(["FAIL %s: not a regular file" % name])
            with open(path, "rb", opener=open_asset) as source:
                opened = os.fstat(source.fileno())
                if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
                    raise GateRefused(["FAIL %s: asset changed while opening" % name])
                with open(os.path.join(snapshot, name), "xb") as target:
                    shutil.copyfileobj(source, target)
        except OSError as error:
            raise AddendumError("cannot copy release asset " + name) from error


def build(directory, cosign="cosign", historical=False):
    """Return (text, rows that did not pass). Raises AddendumError when the set cannot be published as it is."""
    with tempfile.TemporaryDirectory() as snapshot:
        copy_assets(directory, snapshot)
        return build_from_snapshot(snapshot, cosign, historical)


def build_from_snapshot(directory, cosign, historical):
    accepted, lines = report_gate.inspect_directory(directory, acceptance=True, historical=historical,
                                                    release_type=None)
    if accepted is None:
        raise AddendumError("no acceptance manifest in the directory")
    version = accepted.version
    if historical:
        pinned = HISTORICAL_SETS.get(version)
        if version is None or pinned is None or accepted.manifest_name is None \
                or report_gate.sha256_file(os.path.join(directory, accepted.manifest_name)) != pinned:
            raise AddendumError("--historical applies only to a pinned published acceptance set")
    if lines:
        raise GateRefused(lines)
    verify_signature(directory, version, cosign)
    check_sets = report_gate.approved_check_sets()
    clients = [report_gate.client_report(row, accepted.reports[row], version, check_sets) for row in CLIENT_ORDER
               if row in accepted.reports]
    dated = all(client["date"] for client in clients)
    signed = None
    if not dated and not report_gate.client_run_dates_required(version):
        signed = signing_date(directory, version)
    declared = sorted(entry["row"] for entry in accepted.manifest["reports"])
    results = {row: report_gate.report_result(accepted.reports[row]) for row in declared}
    not_passed = ["acceptance-%s.json" % row for row in declared if results[row] != "PASS"]

    text = ["## Acceptance results", ""]
    text.append("Generated from the signed acceptance reports of NetOps %s: the reports (`acceptance-*.json`) listed in "
                "`netops-%s-acceptance-manifest.json` and covered by the signed checksum list `netops-%s-SHA256SUMS`, "
                "assets of this release." % (version, version, version))
    text.append("")
    when = (" on %s (UTC)" % signed) if signed else ""
    who = "the release workflow" if workflow_signed(version) else "the maintainer"
    text.append("The acceptance ran on the release candidate image before %s signed the release checksum list%s. "
                "The published %s image is that image: source commit `%s`, image index digest `%s`."
                % (who, when, version, accepted.commit, accepted.image))
    text.append("")
    if historical:
        text.append("These %s reports precede the structured blind installation fields and the image probe reports "
                    "that the acceptance of later releases records." % version)
        text.append("")
    if not_passed:
        text.append("Overall result: FAIL. %d of %d reports did not pass." % (len(not_passed), len(declared)))
    else:
        text.append("Overall result: PASS. All %d reports passed." % len(declared))
    text.append("")
    if clients:
        text.append("### MCP clients")
        text.append("")
        if dated:
            text += ["| Client | Version | Platform | Date (UTC) | Result | Checks passed |", "|---|---|---|---|---|---|"]
        else:
            text += ["| Client | Version | Platform | Result | Checks passed |", "|---|---|---|---|---|"]
        for client in clients:
            row = [cell(client["name"]), cell(client["version"]), cell(client["platform"])]
            row += [client["date"]] if dated else []
            row += [client["overall"], "%d/%d" % (client["passed"], client["total"])]
            text.append("| " + " | ".join(row) + " |")
        text.append("")
        text.append("Each client ran the check set `%s` against the image index digest above." % cell(clients[0]["check_set"]))
        text.append("")
    text.append("### Acceptance reports")
    text.append("")
    text += ["| Report | Result | Checks passed | Detail |", "|---|---|---|---|"]
    notes = []
    for row in declared:
        report = accepted.reports[row]
        file = "acceptance-%s.json" % row
        passed = sum(1 for check in report["checks"] if check["status"] == "PASS")
        text.append("| `%s` | %s | %d/%d | %s |" % (file, results[row], passed, len(report["checks"]), detail(row, report)))
        if isinstance(report.get("signature_scope"), str) and report["signature_scope"].strip():
            notes.append("- `%s`: %s" % (file, cell(report["signature_scope"].strip())))
    if notes:
        text += ["", "Signature scope recorded in the reports:", ""] + notes
    text = "\n".join(text) + "\n"
    names = sorted(os.listdir(directory))
    asset_names = {name.lower() for name in names if report_gate.ASSET_NAME.fullmatch(name)}
    findings = dict(report_gate.public_text_findings(text, asset_names))
    findings["private path"] = len(report_gate.PATHS.findall(text))
    findings["private marker"] = sum(1 for marker in report_gate.privacy_rules() if marker.search(text))
    findings = sorted(kind for kind, count in findings.items() if count)
    if findings:
        raise AddendumError("the addendum would publish " + ", ".join(findings))
    return text, not_passed


def main():
    parser = argparse.ArgumentParser(description="Write the acceptance addendum of a GitHub release from the signed acceptance reports")
    parser.add_argument("directory")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--output")
    group.add_argument("--check")
    parser.add_argument("--cosign", default="cosign")
    parser.add_argument("--historical", action="store_true")
    args = parser.parse_args()
    try:
        text, not_passed = build(args.directory, args.cosign, args.historical)
    except GateRefused as error:
        for line in error.lines:
            print(line, file=sys.stderr)
        print("release_addendum=FAIL: %s" % error, file=sys.stderr)
        return 1
    except (AddendumError, OSError, UnicodeDecodeError, ValueError) as error:
        print("release_addendum=FAIL: %s" % error, file=sys.stderr)
        return 1
    verdict = 0
    if args.check:
        try:
            with open(args.check, encoding="utf-8") as stream:
                current = stream.read()
        except (OSError, UnicodeDecodeError):
            current = None
        if current != text:
            print("release_addendum=FAIL: %s is not the addendum of the signed reports" % os.path.basename(args.check), file=sys.stderr)
            return 1
    elif args.output:
        with open(args.output, "w", encoding="utf-8") as stream:
            stream.write(text)
        print("release_addendum=written %s" % os.path.basename(args.output))
    else:
        sys.stdout.write(text)
    if not_passed:
        print("release_addendum=FAIL: acceptance result FAIL: %s" % ", ".join(not_passed), file=sys.stderr)
        verdict = 1
    elif args.check:
        print("release_addendum=PASS")
    return verdict


if __name__ == "__main__":
    sys.exit(main())
