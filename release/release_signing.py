#!/usr/bin/env python3
"""Checks of the release signing workflow (.github/workflows/release.yml) before it signs the checksum list.

The workflow runs on the push of a release tag v1.0.N. It signs the checksum list of the draft release of that tag
with the identity of the workflow and attests the release assets. These checks bind the draft to the tag, to the
candidate run named by the release manifest and to the files that run produced. Every finding prints a FAIL line on
standard error and the command exits with 1; nothing is signed after a failed check. Standard output carries only
the run_id and release_type lines of the manifest command.

    release_signing.py draft --releases FILE --tag TAG
        FILE holds the JSON list of the repository releases, drafts included. Requires exactly one draft release of
        TAG, no published release of TAG and no Sigstore bundle in the draft yet.
    release_signing.py manifest --assets DIR --version V --commit SHA --repository OWNER/NAME
        The release manifest of the draft names version V, the commit and repository of the tag; prints
        run_id=<candidate run> and release_type=<minor|major> for $GITHUB_OUTPUT.
    release_signing.py runs --run FILE --ci-runs FILE --run-id N --commit SHA --repository OWNER/NAME
        FILE (--run) is the candidate run N, FILE (--ci-runs) the list of ci.yml runs of the commit. The candidate run
        of candidate.yml completed successfully on the commit, and ci.yml passed on a push of the commit.
    release_signing.py match --assets DIR --version V --candidate DIR --actions DIR [--actions DIR ...]
        Every candidate file of the candidate run (except its own checksum list, which the signed list replaces) and
        every acceptance report of its runtime jobs is in the draft with the same bytes, and the draft holds no
        acceptance-actions-* report that the run did not produce.
"""
import argparse
import hashlib
import json
import os
import re
import sys

TAG = re.compile(r"v(1\.0\.(?:0|[1-9][0-9]*))")
COMMIT = re.compile(r"[0-9a-f]{40}")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
ACTIONS_REPORT = re.compile(r"acceptance-actions-[a-z0-9]+(?:-[a-z0-9]+)*\.json")
CANDIDATE_WORKFLOW = ".github/workflows/candidate.yml"
CI_WORKFLOW = ".github/workflows/ci.yml"


def read_json(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 16), b""):
            digest.update(block)
    return digest.hexdigest()


def regular_files(directory):
    """{name: path} of the regular files directly in directory; a link or a subdirectory is a finding."""
    files, findings = {}, []
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if os.path.islink(path) or not os.path.isfile(path):
            findings.append("%s in %s is not a regular file" % (name, os.path.basename(os.path.normpath(directory))))
        elif not SAFE_NAME.fullmatch(name):
            findings.append("unsafe file name in %s" % os.path.basename(os.path.normpath(directory)))
        else:
            files[name] = path
    return files, findings


def check_draft(releases, tag):
    if not TAG.fullmatch(tag):
        return ["%s is not a release tag v1.0.N" % tag]
    if not isinstance(releases, list) or not all(isinstance(item, dict) for item in releases):
        return ["the release list is not a JSON list of releases"]
    of_tag = [item for item in releases if item.get("tag_name") == tag]
    published = [item for item in of_tag if item.get("draft") is not True]
    drafts = [item for item in of_tag if item.get("draft") is True]
    findings = []
    if published:
        findings.append("%s is already published; a published release is never signed again" % tag)
    if len(drafts) != 1:
        findings.append("expected exactly one draft release of %s, found %d" % (tag, len(drafts)))
        return findings
    assets = drafts[0].get("assets")
    if not isinstance(assets, list) or not all(isinstance(item, dict) and isinstance(item.get("name"), str) for item in assets):
        findings.append("the draft release of %s has no readable asset list" % tag)
        return findings
    if not assets:
        findings.append("the draft release of %s has no assets" % tag)
    bundle = "netops-%s-SHA256SUMS.sigstore.json" % tag[1:]
    if any(item["name"] == bundle for item in assets):
        findings.append("the draft release of %s already holds %s; remove it to sign again" % (tag, bundle))
    return findings


def check_manifest(assets, version, commit, repository):
    """(findings, candidate run id, release type) of the release manifest of the draft."""
    if not TAG.fullmatch("v" + version) or not COMMIT.fullmatch(commit) or not REPOSITORY.fullmatch(repository):
        return ["version, commit or repository malformed"], None, None
    name = "netops-%s-manifest.json" % version
    try:
        manifest = read_json(os.path.join(assets, name))
    except (OSError, ValueError):
        return ["%s is missing or not JSON" % name], None, None
    if not isinstance(manifest, dict):
        return ["%s is not a JSON object" % name], None, None
    findings = []
    source = manifest.get("source") if isinstance(manifest.get("source"), dict) else {}
    if manifest.get("version") != version:
        findings.append("%s names another version than the tag v%s" % (name, version))
    if source.get("commit") != commit:
        findings.append("%s is for another commit than the tag" % name)
    if source.get("repository") != repository:
        findings.append("%s is for another repository" % name)
    build = manifest.get("build") if isinstance(manifest.get("build"), dict) else {}
    run_id = build.get("workflow_run_id")
    if not isinstance(run_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id):
        findings.append("%s has no candidate run (build.workflow_run_id)" % name)
        run_id = None
    release_type = manifest.get("release_type")
    if release_type not in ("minor", "major"):
        findings.append("%s has no valid release_type" % name)
    return findings, run_id, release_type


def check_runs(run, ci_runs, run_id, commit, repository):
    findings = []
    if not isinstance(run, dict):
        return ["the candidate run is not a JSON object"]
    repo = run.get("repository") if isinstance(run.get("repository"), dict) else {}
    if str(run.get("id")) != run_id or repo.get("full_name") != repository:
        findings.append("the candidate run is not run %s of %s" % (run_id, repository))
    if run.get("path") != CANDIDATE_WORKFLOW:
        findings.append("run %s is not a run of %s" % (run_id, CANDIDATE_WORKFLOW))
    if run.get("head_sha") != commit:
        findings.append("run %s built another commit than the tag" % run_id)
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        findings.append("run %s of %s did not complete successfully" % (run_id, CANDIDATE_WORKFLOW))
    listed = ci_runs.get("workflow_runs") if isinstance(ci_runs, dict) else None
    if not isinstance(listed, list):
        return findings + ["the ci.yml run list has no workflow_runs"]
    passed = [item for item in listed if isinstance(item, dict) and item.get("path") == CI_WORKFLOW
              and item.get("head_sha") == commit and item.get("event") == "push"
              and item.get("status") == "completed" and item.get("conclusion") == "success"]
    if not passed:
        findings.append("%s has no successful push run on the commit of the tag" % CI_WORKFLOW)
    return findings


def check_match(assets, version, candidate, actions):
    findings = []
    draft, problems = regular_files(assets)
    findings += problems
    expected = {}
    sums = "netops-%s-SHA256SUMS" % version
    files, problems = regular_files(candidate)
    findings += problems
    if "netops-%s-manifest.json" % version not in files:
        findings.append("the candidate artifact has no netops-%s-manifest.json" % version)
    for name, path in files.items():
        if name != sums:
            expected[name] = path
    reports = 0
    for directory in actions:
        files, problems = regular_files(directory)
        findings += problems
        for name, path in files.items():
            if not ACTIONS_REPORT.fullmatch(name):
                findings.append("%s of an acceptance artifact is not an acceptance-actions report" % name)
            elif name in expected:
                findings.append("%s is in more than one artifact" % name)
            else:
                expected[name] = path
                reports += 1
    if not reports:
        findings.append("the acceptance artifacts hold no acceptance-actions report")
    for name, path in sorted(expected.items()):
        if name not in draft:
            findings.append("%s of the candidate run is missing in the draft release" % name)
        elif sha256_file(draft[name]) != sha256_file(path):
            findings.append("%s in the draft release differs from the file of the candidate run" % name)
    for name in sorted(draft):
        if ACTIONS_REPORT.fullmatch(name) and name not in expected:
            findings.append("%s in the draft release was not produced by the candidate run" % name)
    return findings


def report(findings, name):
    for line in findings:
        print("FAIL " + line, file=sys.stderr)
    print("%s=%s" % (name, "FAIL" if findings else "PASS"), file=sys.stderr)
    return 1 if findings else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    draft = commands.add_parser("draft")
    draft.add_argument("--releases", required=True)
    draft.add_argument("--tag", required=True)
    manifest = commands.add_parser("manifest")
    manifest.add_argument("--assets", required=True)
    manifest.add_argument("--version", required=True)
    manifest.add_argument("--commit", required=True)
    manifest.add_argument("--repository", required=True)
    runs = commands.add_parser("runs")
    runs.add_argument("--run", required=True)
    runs.add_argument("--ci-runs", required=True)
    runs.add_argument("--run-id", required=True)
    runs.add_argument("--commit", required=True)
    runs.add_argument("--repository", required=True)
    match = commands.add_parser("match")
    match.add_argument("--assets", required=True)
    match.add_argument("--version", required=True)
    match.add_argument("--candidate", required=True)
    match.add_argument("--actions", required=True, action="append")
    args = parser.parse_args(argv)
    try:
        if args.command == "draft":
            return report(check_draft(read_json(args.releases), args.tag), "release_signing_draft")
        if args.command == "manifest":
            findings, run_id, release_type = check_manifest(args.assets, args.version, args.commit, args.repository)
            if not findings:
                print("run_id=%s" % run_id)
                print("release_type=%s" % release_type)
            return report(findings, "release_signing_manifest")
        if args.command == "runs":
            return report(check_runs(read_json(args.run), read_json(args.ci_runs), args.run_id, args.commit, args.repository),
                          "release_signing_runs")
        return report(check_match(args.assets, args.version, args.candidate, args.actions), "release_signing_match")
    except (OSError, ValueError) as error:
        return report(["input not readable: %s" % type(error).__name__], "release_signing_" + args.command)


if __name__ == "__main__":
    sys.exit(main())
