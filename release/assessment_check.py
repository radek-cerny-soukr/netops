#!/usr/bin/env python3
import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
PLATFORM = re.compile(r"[a-z0-9]+/[a-z0-9_]+")
ARCHITECTURE = re.compile(r"[a-z0-9_]+")
UNAVAILABLE_FIX = re.compile(
    r"\b(?:no (?:fix|patch|(?:fixed|patched) version)\b"
    r"|(?:fix|patch|(?:fixed|patched) version) (?:is |has )?not (?:yet )?(?:been )?(?:available|released)\b"
    r"|no (?P<series>\d+\.\d+) release contains the fix\b)",
    re.IGNORECASE,
)
PYTHON_VERSION = re.compile(r"\d+\.\d+\.\d+")


def unique_json_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate JSON key in vulnerability assessments")
        result[name] = value
    return result


def applies_to_image(record, image):
    if "image_digests" not in record:
        return "requires" not in record
    scope = record["image_digests"]
    if (not isinstance(scope, dict) or not scope or any(
            not PLATFORM.fullmatch(platform) or not isinstance(digests, list) or not digests or
            any(not isinstance(digest, str) or not DIGEST.fullmatch(digest) for digest in digests)
            for platform, digests in scope.items())):
        raise ValueError("image_digests must map platforms to nonempty lists of SHA-256 digests")
    if "requires" in record and record["requires"] != "nul-rejection":
        return False
    return (isinstance(image, dict) and isinstance(image.get("platform"), str)
            and image.get("digest") in scope.get(image["platform"], []))


def load_assessments(released_path=None, *, image=None):
    """Resolve record precedence by finding identity, then enforce applicability."""
    repository_path = Path(__file__).resolve().with_name("vulnerability-assessments.json")
    historical_path = repository_path.with_name("historical-vulnerability-assessments.json")
    released, historical, repository = defaultdict(list), defaultdict(list), defaultdict(list)
    architecture_records = []
    sources = [(historical_path, historical), (repository_path, repository)]
    if released_path:
        sources.insert(0, (Path(released_path), released))
    for path, assessments in sources:
        try:
            with path.open(encoding="utf-8") as stream:
                records = json.load(stream, object_pairs_hook=unique_json_object)
        except FileNotFoundError:
            if path != repository_path:
                continue
            raise
        if not isinstance(records, list) or any(
            not isinstance(item, dict) or any(
                not isinstance(item.get(field), str) or not item[field].strip()
                for field in ("id", "package", "version", "type"))
            for item in records
        ):
            raise ValueError("assessments must be a list of records with id, package, version and type: " + str(path))
        for item in records:
            identity = item["id"], item["package"], item["version"], item["type"]
            if "fix_unavailable_for" in item:
                # Only current repository decisions can authorize an APK exception.
                # They coexist with the general assessment for the same package.
                if assessments is repository and applies_to_image(item, image):
                    architecture_records.append(item)
                continue
            if assessments is historical and "image_digests" not in item:
                raise ValueError("historical assessments require image_digests")
            candidates = assessments[identity]
            # Only image-specific records coexist. A new general decision replaces
            # the entire set, and narrowing its scope removes the general fallback.
            scope = ("image_digests", "image_bindings")
            if not any(k in item for k in scope) or (candidates and not any(k in candidates[0] for k in scope)):
                candidates.clear()
            if applies_to_image(item, image):
                candidates.append(item)
    for identity, records in historical.items():
        current = repository.get(identity, [])
        if not current or (records and all(binding_problem(item, image) for item in current)):
            repository[identity] = records
    # A repository identity without a matching record still supersedes the release asset.
    released.update(repository)
    return [item for records in released.values() for item in records] + architecture_records


def finding_identity(item):
    return tuple(item.get(k) for k in ("id", "package", "version", "type"))


def written_assessment(item):
    return (item.get("exploitable") is False
            and isinstance(item.get("reasoning"), str) and bool(item["reasoning"].strip())
            and isinstance(item.get("evidence"), str) and bool(item["evidence"].strip()))


def assessed_apks(assessments, platform):
    approved, refused = set(), set()
    for item in assessments:
        if item.get("type") != "apk":
            continue
        scope = item.get("fix_unavailable_for")
        if "fix_unavailable_for" not in item:
            if item.get("exploitable") is True:
                refused.add(finding_identity(item))
            continue
        if not isinstance(scope, list) or platform not in scope:
            continue
        valid = all(value in ("linux/amd64", "linux/arm64") for value in scope) and written_assessment(item)
        (approved if valid else refused).add(finding_identity(item))
    return approved - refused


def gate_image(gate, digest=None, architecture=None):
    """Digest and architecture of the scanned image, from the image record that scan_gate took from the scan.

    The arguments only fill a value that the record lacks; a different value is an error (ValueError), so that no
    argument can replace the identity of the image that was actually scanned."""
    image = gate.get("image") if isinstance(gate.get("image"), dict) else {}
    if image.get("conflict"):
        raise ValueError("the gate result has a conflicting image identity: %s" % image["conflict"])
    found = {}
    for field, given, pattern in (("digest", digest, DIGEST), ("architecture", architecture, ARCHITECTURE)):
        recorded = image.get(field) if isinstance(image.get(field), str) and pattern.fullmatch(image[field]) else None
        if given is not None and not pattern.fullmatch(given):
            raise ValueError("--%s %r is not valid" % ("image-digest" if field == "digest" else field, given))
        if recorded and given and given != recorded:
            raise ValueError("the scanned image has %s %s, not %s; the argument cannot override the scan"
                             % (field, recorded, given))
        found[field] = recorded or given
    platform = image.get("platform")
    if isinstance(platform, str) and PLATFORM.fullmatch(platform):
        arch = platform.split("/")[1]
        if found["architecture"] and arch != found["architecture"]:
            raise ValueError("the scanned image platform %s conflicts with architecture %s" % (platform, found["architecture"]))
        found["architecture"] = arch
        if found["digest"] == image.get("digest") and found["digest"]:
            found["platform"] = platform
    return found


def binding_problem(item, image):
    """None when an assessment applies to the scanned image, else why not.

    An assessment with ``image_bindings`` was made on specific images, for example by a probe of one digest; it
    covers a finding only on an image of the same architecture and digest. Without the field it is not bound."""
    if "image_bindings" not in item:
        return None
    bindings = item["image_bindings"]
    if not isinstance(bindings, list) or not bindings or not all(
            isinstance(b, dict) and isinstance(b.get("digest"), str) and DIGEST.fullmatch(b["digest"])
            and isinstance(b.get("architecture"), str) and ARCHITECTURE.fullmatch(b["architecture"]) for b in bindings):
        return "image_bindings must be a nonempty list of {architecture, digest sha256:<64 hex>}"
    bound = ", ".join("linux/%s %s" % (b["architecture"], b["digest"]) for b in bindings)
    image = image or {}
    digest = image.get("digest")
    architecture = image.get("architecture")
    if not architecture and image.get("platform"):
        architecture = image["platform"].split("/")[-1]
    if not digest or not architecture:
        return "the assessment is bound to %s, but the scan result names no image digest and architecture" % bound
    if not any(b["architecture"] == architecture and b["digest"] == digest for b in bindings):
        return "the assessment is bound to %s, not to the scanned linux/%s %s; repeat the evidence on this image " \
               "and add its binding" % (bound, architecture, digest)
    return None


def same_fix_versions(assessed, scanned):
    """Compare the recorded and scanned version lists without regard to order."""
    for versions in (assessed, scanned):
        if not isinstance(versions, list) or not versions or not all(
                isinstance(version, str) and version for version in versions):
            return False
    return sorted(assessed) == sorted(scanned)


def fix_problem(item, finding):
    """Check fix availability claims against the fix and package version in the scan."""
    versions = finding.get("fix_versions")
    if (finding.get("fix_state") != "fixed" or not isinstance(versions, list) or not versions
            or not all(isinstance(version, str) and version for version in versions)):
        return None

    problem = "the assessment says the fix is unavailable, but the scan lists " + ", ".join(versions)
    if item.get("fixed_version_not_released") is True:
        scanned = finding.get("version")
        if not same_fix_versions(item.get("fix_unavailable_versions"), versions) or scanned in versions:
            return problem
        if ((item.get("package"), item.get("type")) == ("python", "binary")
                and isinstance(scanned, str) and PYTHON_VERSION.fullmatch(scanned)):
            installed = tuple(map(int, scanned.split(".")))
            for version in versions:
                if PYTHON_VERSION.fullmatch(version):
                    fixed = tuple(map(int, version.split(".")))
                    if installed[:2] == fixed[:2] and installed >= fixed:
                        return problem + "; the scan found Python " + scanned
        # scan_gate validates the dated evidence for a recorded release exception.
        return None

    for field in ("reasoning", "evidence"):
        for claim in UNAVAILABLE_FIX.finditer(item[field]):
            series = claim["series"]
            if series is None or any(version.startswith(series + ".") for version in versions):
                return problem
    return None


def check(gate, assessments, image=None):
    status = gate.get("status")
    exceptions = gate.get("fix_unavailable_assessed", [])
    if status == "pass" and not exceptions:
        return 0, "no finding needs an assessment"
    if status not in ("pass", "needs-assessment"):
        return 1, "gate status %s" % status
    if exceptions:
        index = gate.get("apk_index")
        if (not isinstance(index, dict) or index.get("source") != "https"
                or not isinstance(index.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", index["sha256"])):
            return 1, "APK exceptions require an HTTPS APKINDEX with a SHA-256 digest"
        if any(entry.get("severity") != "High" for entry in exceptions):
            return 1, "only High findings qualify for an APK exception"
    image = image or gate_image(gate)
    valid = [item for item in assessments if "fix_unavailable_for" not in item and written_assessment(item)]
    indexed = defaultdict(list)
    for item in valid:
        indexed[finding_identity(item)].append(item)
    label = lambda entry: "|".join(str(part) for part in finding_identity(entry))
    missing, mismatched, conflicting = set(), set(), set()
    platform = "linux/" + (image.get("architecture") or "")
    approved = assessed_apks((item for item in assessments if not binding_problem(item, image)), platform)
    for entry in exceptions:
        if finding_identity(entry) not in approved:
            missing.add(label(entry))
    for entry in gate.get("assessment_required", []):
        candidates = indexed.get(finding_identity(entry))
        if not candidates:
            missing.add(label(entry))
            continue
        binding_errors, fix_errors = set(), set()
        for item in candidates:
            if problem := binding_problem(item, image):
                binding_errors.add("%s (%s)" % (label(entry), problem))
            elif problem := fix_problem(item, entry):
                fix_errors.add("%s (%s)" % (label(entry), problem))
            else:
                break
        else:
            if fix_errors:
                conflicting.update(fix_errors)
            else:
                mismatched.update(binding_errors)
    if missing or mismatched or conflicting:
        parts = (["not covered by the merged assessments: " + ", ".join(sorted(missing))] if missing else [])
        if mismatched:
            parts.append("assessment does not apply to this image: " + "; ".join(sorted(mismatched)))
        if conflicting:
            parts.append("assessment contradicts known fixes: " + "; ".join(sorted(conflicting)))
        return 1, "; ".join(parts)
    return 0, "every finding is covered by the merged assessments"


def main():
    parser = argparse.ArgumentParser(description="Compare a scan gate result with released and current repository assessments")
    parser.add_argument("gate")
    parser.add_argument("--assessments", help="Optional release asset; repository assessments take precedence")
    parser.add_argument("--image-digest", help="digest of the scanned platform image, only when the gate result names none")
    parser.add_argument("--architecture", help="architecture of the scanned image, only when the gate result names none")
    args = parser.parse_args()
    try:
        with open(args.gate, encoding="utf-8") as stream:
            gate = json.load(stream)
        if not isinstance(gate, dict):
            raise ValueError("the gate result is not a JSON object")
        image = gate_image(gate, args.image_digest, args.architecture)
        assessments = load_assessments(args.assessments, image=image)
        rc, message = check(gate, assessments, image)
    except (OSError, ValueError) as error:
        rc, message = 2, "%s: %s" % (type(error).__name__, error)
    print("assessment_check=%s %s" % ("ok" if rc == 0 else "failed", message))
    return rc


if __name__ == "__main__":
    sys.exit(main())
