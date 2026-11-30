#!/usr/bin/env python3
import argparse
import json
import re
import sys
from datetime import date, datetime, timezone
from urllib.parse import urlparse

from assessment_check import DIGEST, PLATFORM, binding_problem, load_assessments

BLOCKING = {"Critical", "High"}
SEVERITIES = {"Critical", "High", "Medium", "Low", "Negligible", "Unknown"}
MAX_DB_AGE_HOURS = 48
MAX_FIX_CHECK_AGE_DAYS = 14


def db_built(report):
    db = report.get("descriptor", {}).get("db")
    if not isinstance(db, dict):
        return None
    for holder in (db.get("status"), db):
        if isinstance(holder, dict) and isinstance(holder.get("built"), str):
            return holder["built"]
    return None


def image_identity(report, name):
    """Digest and architecture of the scanned image, so that assessment_check can apply digest-bound assessments.

    The identity comes from the scan metadata (Grype ``source.target``). ``--name linux/<arch>`` only fills an
    architecture that the metadata lacks; a different architecture in the name is a conflict (``conflict``)."""
    source = report.get("source")
    target = source.get("target") if isinstance(source, dict) else None
    target = target if isinstance(target, dict) else {}
    repository = target.get("repoDigests") if isinstance(target.get("repoDigests"), list) else []
    digests = set()
    for value in [target.get("userInput")] + repository:
        if isinstance(value, str) and "@" in value:
            candidate = value.rsplit("@", 1)[1]
            if re.match(r"^sha256:[0-9a-f]{64}$", candidate):
                digests.add(candidate)
    scanned = target.get("architecture") if isinstance(target.get("architecture"), str) and target["architecture"] else None
    match = re.search(r"(?:^|\s)linux/([a-z0-9_]+)$", name or "")
    named = match.group(1) if match else None
    identity = {"digest": digests.pop() if len(digests) == 1 else None, "architecture": scanned or named}
    if scanned and named and scanned != named:
        identity["architecture"] = None
        identity["conflict"] = "the scan metadata names architecture %s, --name says linux/%s" % (scanned, named)
    return identity


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def scan_image(report):
    """Use a digest-pinned image reference also confirmed by Grype's repoDigests."""
    source = report.get("source") if isinstance(report, dict) else None
    if not isinstance(source, dict) or source.get("type") != "image":
        return None
    target = source.get("target")
    if not isinstance(target, dict):
        return None
    ref = target.get("userInput")
    refs = target.get("repoDigests")
    if not isinstance(ref, str) or not isinstance(refs, list) or ref not in refs:
        return None
    name, _, digest = ref.rpartition("@")
    platform = f"{target.get('os')}/{target.get('architecture')}"
    if name and DIGEST.fullmatch(digest) and PLATFORM.fullmatch(platform):
        return {"platform": platform, "digest": digest}
    return None


def evaluate(report, now, assessments=()):
    if not isinstance(report, dict) or not isinstance(report.get("matches"), list):
        return {"status": "unknown", "reason": "report has no matches list"}
    built = db_built(report)
    if built is None:
        return {"status": "unknown", "reason": "report does not name the vulnerability database build time"}
    try:
        age = (now - parse_time(built)).total_seconds() / 3600
    except ValueError:
        return {"status": "unknown", "reason": "database build time is not ISO 8601: " + built}
    if age > MAX_DB_AGE_HOURS or age < -1:
        return {"status": "unknown", "reason": "database age %.1f h is outside 0..%d h" % (age, MAX_DB_AGE_HOURS)}

    def finding_identity(item):
        return tuple(item.get(k) for k in ("id", "package", "version", "type"))

    def unavailable_fix(assessment):
        if not isinstance(assessment, dict):
            return False
        try:
            checked = assessment.get("fix_unavailable_checked")
            # Require the calendar-date ISO form, not a timestamp or compact date.
            if not isinstance(checked, str) or date.fromisoformat(checked).isoformat() != checked:
                return False
            age_days = (now.date() - date.fromisoformat(checked)).days
            url = urlparse(assessment.get("fix_unavailable_evidence", ""))
            valid_url = (url.scheme == "https" and bool(url.hostname)
                         and not any(c.isspace() for c in url.netloc))
        except (TypeError, ValueError, AttributeError):
            return False
        versions = assessment.get("fix_unavailable_versions")
        return (assessment.get("fixed_version_not_released") is True
                and 0 <= age_days <= MAX_FIX_CHECK_AGE_DAYS
                and valid_url
                and isinstance(versions, list) and bool(versions)
                and all(isinstance(v, str) and v.strip() for v in versions)
                and assessment.get("exploitable") is False
                and isinstance(assessment.get("reasoning"), str) and assessment["reasoning"].strip()
                and isinstance(assessment.get("evidence"), str) and assessment["evidence"].strip())

    unavailable = {finding_identity(a): a["fix_unavailable_versions"]
                   for a in assessments if unavailable_fix(a)}
    fixable, unfixed, counts = [], [], {}
    for match in report["matches"]:
        vuln = match.get("vulnerability", {})
        artifact = match.get("artifact", {})
        severity = vuln.get("severity")
        if severity not in SEVERITIES or not vuln.get("id") or not all(artifact.get(k) for k in ("name", "version", "type")):
            return {"status": "unknown", "reason": "finding with unknown severity or missing id, package, version or type"}
        counts[severity] = counts.get(severity, 0) + 1
        fix = vuln.get("fix", {})
        entry = {"id": vuln.get("id"), "severity": severity, "package": artifact.get("name"),
                 "version": artifact.get("version"), "type": artifact.get("type"),
                 "fix_state": fix.get("state"), "fix_versions": fix.get("versions", [])}
        (fixable if severity in BLOCKING and fix.get("state") == "fixed"
         and not (finding_identity(entry) in unavailable
                  and unavailable[finding_identity(entry)] == entry["fix_versions"]) else unfixed).append(entry)
    sort_key = lambda e: (e["severity"], e["id"] or "", e["package"] or "")
    result = {"database_built": built, "database_age_hours": round(age, 1), "counts": counts,
              "fixable_blocking": sorted(fixable, key=sort_key), "assessment_required": sorted(unfixed, key=sort_key)}
    if fixable:
        result["status"] = "fail"
    elif unfixed:
        result["status"] = "needs-assessment"
    else:
        result["status"] = "pass"
    return result


def markdown(name, result):
    lines = ["### Vulnerability gate: " + name, "", "Status: **" + result["status"] + "**"]
    if "reason" in result:
        lines.append("Reason: " + result["reason"])
        return "\n".join(lines) + "\n"
    lines.append("Database built %s (%s h old); counts %s" % (
        result["database_built"], result["database_age_hours"], json.dumps(result["counts"], sort_keys=True)))
    for title, key in (("Fixable High/Critical (blocks)", "fixable_blocking"),
                       ("Every other finding, any severity (written assessment required before release)", "assessment_required")):
        if result[key]:
            lines += ["", title, "", "| ID | Severity | Package | Version | Fix |", "|---|---|---|---|---|"]
            lines += ["| %s | %s | %s | %s | %s |" % (e["id"], e["severity"], e["package"], e["version"],
                                                     ", ".join(e["fix_versions"]) or e["fix_state"])
                      for e in result[key]]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report")
    parser.add_argument("--name", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--summary")
    parser.add_argument("--assessments", help="Optional release asset; repository assessments take precedence")
    args = parser.parse_args()
    report = None
    image = {}
    try:
        with open(args.report, encoding="utf-8") as stream:
            report = json.load(stream)
        verified = scan_image(report)
        image = image_identity(report, args.name) if isinstance(report, dict) else {}
        if "conflict" in image:
            result = {"status": "unknown", "reason": "image identity: " + image["conflict"]}
        else:
            if verified:
                image.update(verified)
            assessments = load_assessments(args.assessments, image=image)
            applicable = [item for item in assessments if binding_problem(item, image) is None]
            result = evaluate(report, datetime.now(timezone.utc), applicable)
    except (OSError, ValueError) as error:
        result = {"status": "unknown", "reason": "%s: %s" % (type(error).__name__, error)}
    result["name"] = args.name
    if isinstance(report, dict):
        result["image"] = image
    with open(args.output, "w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=1, sort_keys=True)
        stream.write("\n")
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as stream:
            stream.write(markdown(args.name, result))
    print("scan_gate=%s name=%s" % (result["status"], args.name))
    return {"pass": 0, "needs-assessment": 0, "fail": 1}.get(result["status"], 2)


if __name__ == "__main__":
    sys.exit(main())
