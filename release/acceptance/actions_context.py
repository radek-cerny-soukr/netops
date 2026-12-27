"""Bind Actions acceptance reports to the native runner and the running Compose image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
NUMBER = re.compile(r"[1-9][0-9]*")
ARCHES = {"x86_64": "amd64", "aarch64": "arm64"}
INDEX_TYPES = {"application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json"}
MANIFEST_TYPES = {"application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json"}

# Select only identity fields. Older daemons omit ImageManifestDescriptor.
CONTAINER_FORMAT = (
    '{"id":{{json .Id}},"status":{{json .State.Status}},"image":{{json .Config.Image}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"config":{{json .Image}},"descriptor":{{json (index . "ImageManifestDescriptor")}}}'
)


class ContextError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ContextError(message)


def runtime(commit, index):
    env = os.environ
    arch = ARCHES.get(platform.machine())
    require(sys.platform == "linux" and arch and arch == env.get("ARCH"), "native Linux architecture mismatch")
    require(re.fullmatch("[0-9a-f]{40}", commit or "") and commit == env.get("GITHUB_SHA"), "commit mismatch")
    require(DIGEST.fullmatch(index or "") and index == env.get("INDEX_DIGEST"), "index mismatch")
    run_id = env.get("GITHUB_RUN_ID", "")
    attempt = env.get("GITHUB_RUN_ATTEMPT", "")
    require(NUMBER.fullmatch(run_id) and NUMBER.fullmatch(attempt), "invalid run ID or attempt")
    require(env.get("GITHUB_JOB") == "runtime", "unexpected Actions job")
    return dict(architecture=arch, workflow_run_id=run_id, workflow_run_attempt=attempt, job=env["GITHUB_JOB"])


def report_fields(args):
    fields = runtime(args.commit, args.image_digest)
    digest = os.environ["NETOPS_ACTIONS_PLATFORM_DIGEST"]
    require(DIGEST.fullmatch(digest) and digest != args.image_digest, "invalid platform digest")
    if hasattr(args, "image"):
        require(args.image == os.environ.get("IMAGE", "") + "@" + args.image_digest, "unpinned Compose image")
    return dict(fields, platform_digest=digest)


def docker(*args):
    process = subprocess.run(["docker", *args], capture_output=True, timeout=60)
    require(not process.returncode, "Docker %s failed (rc %d)" % (args[0], process.returncode))
    return process.stdout


def registry_document(image, digest, types):
    require(DIGEST.fullmatch(digest), "malformed image digest")
    raw = docker("buildx", "imagetools", "inspect", "--raw", image + "@" + digest)
    require("sha256:" + hashlib.sha256(raw).hexdigest() == digest, "registry content digest mismatch")
    document = json.loads(raw)
    require(document["schemaVersion"] == 2 and document["mediaType"] in types, "unexpected registry document")
    return document


def matches(descriptor, arch):
    target = descriptor["platform"]
    return target["os"] == "linux" and target["architecture"] == arch


def verify(args):
    fields = runtime(args.commit, args.index)
    require(args.arch == fields["architecture"], "matrix architecture mismatch")
    require(re.fullmatch("[0-9a-f]{12,64}", args.container), "expected a single Compose container ID")
    candidate = json.loads(Path(args.manifest).read_bytes())
    require(candidate["schema"] == "netops-release-candidate/1" and candidate["product"] == "netops",
            "unexpected candidate manifest")
    require(candidate["source"]["commit"] == args.commit, "candidate commit mismatch")
    build = candidate["build"]
    require(build["workflow_run_id"] == fields["workflow_run_id"], "candidate run mismatch")
    attempt = build["workflow_run_attempt"]
    require(NUMBER.fullmatch(attempt) and int(attempt) <= int(fields["workflow_run_attempt"]),
            "invalid candidate build attempt")
    image = candidate["image"]
    require(args.image and args.image == image["name"] == os.environ.get("IMAGE"), "candidate image mismatch")
    require(args.index == image["index_digest"], "candidate index mismatch")

    index = registry_document(args.image, args.index, INDEX_TYPES)
    platforms = image["platforms"]
    require(set(platforms) == set(ARCHES.values()), "unexpected candidate platforms")
    found = {}
    for entry in index["manifests"]:
        arch = entry["platform"]["architecture"]
        require(arch in platforms and arch not in found and matches(entry, arch), "unexpected or duplicate platform")
        row = platforms[arch]
        require(row["platform"] == "linux/" + arch and entry["digest"] == row["digest"]
                and DIGEST.fullmatch(row["digest"]), "platform manifest mismatch")
        found[arch] = entry["digest"]
    require(found.keys() == platforms.keys() and len(set(found.values())) == len(found), "missing or shared manifest")
    digest = found[args.arch]
    manifest = registry_document(args.image, digest, MANIFEST_TYPES)
    config = manifest["config"]["digest"]
    require(DIGEST.fullmatch(config), "invalid image config ID")

    container = json.loads(docker("container", "inspect", "--format", CONTAINER_FORMAT, args.container))
    require(container["id"].startswith(args.container) and container["status"] == "running"
            and container["service"] == "netops" and container["project"] == "netops"
            and container["image"] == args.image + "@" + args.index, "wrong or stopped Compose service")
    descriptor = container["descriptor"]
    if descriptor is None:
        require(container["config"] == config, "running image config mismatch")
    else:
        require(descriptor["digest"] == digest and matches(descriptor, args.arch), "running image manifest mismatch")
    return digest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "container", "arch", "image", "index", "commit"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        digest = verify(args)
    except ContextError as error:
        print("Actions context: %s" % error, file=sys.stderr)
        return 1
    except (OSError, subprocess.TimeoutExpired, KeyError, TypeError, ValueError, AttributeError) as error:
        print("Actions context unavailable or malformed (%s)" % type(error).__name__, file=sys.stderr)
        return 1
    print(digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
