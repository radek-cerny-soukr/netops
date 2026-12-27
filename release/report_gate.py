#!/usr/bin/env python3
import argparse
import base64
import binascii
import collections
import datetime
import functools
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import urllib.parse
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ALLOWED_HOSTS = {"ghcr.io", "github.com"}
ASSET_NAME = re.compile(r"(?:compose\.yaml|env\.example|acceptance-[a-z0-9]+(?:-[a-z0-9]+)*\.json|netops-\d+\.\d+\.\d+-(?:SHA256SUMS(?:\.sigstore\.json)?|manifest\.json|acceptance-manifest\.json|vulnerability-assessments\.json|linux-(?:amd64|arm64)(?:\.cdx\.json|-grype\.json|-gate\.json)))")
ALLOWED_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128"))
with open(os.path.join(HERE, "vendor-schema.json"), encoding="utf-8") as _schema:
    VENDOR_SCHEMA = json.load(_schema)
LAB_WORDS = re.compile(r"(?i)\b(?:esxi|vmware|vsphere|proxmox|kvm|qemu|(?<!/)lima|virtualbox|hyper-v|parallels|utm|vm|vms|vmid|virtual machine|hypervisor|home\s?lab|tunnel(?:ed|s)?|ssh relay|port forward(?:ing)?|clean snapshot|vm snapshot|guest)\b")
PATHS = re.compile(r"(?:/home/|/srv/|/Users/|/mnt/|/volume\d|/root/|(?i:[a-z]:\\{1,2}users\\))")
DOTTED = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z][A-Za-z0-9-]{1,62}(?![\w-])")
URL = re.compile(r"[a-z][a-z0-9+.-]*://[^\s\x00-\x1f]*")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
IDENTIFIER = re.compile(r"[^\s\x00-\x1f]+")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
MAC = re.compile(r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f:])")
IPV6 = re.compile(r"(?<![0-9A-Fa-f:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%\w+)?(?![0-9A-Fa-f:])")


@functools.cache
def source_rules():
    spec = importlib.util.spec_from_file_location("source_privacy_rules", os.path.join(HERE, "..", "scripts", "check_release.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def privacy_rules():
    rules = source_rules()
    return (*rules.PRIVATE_MARKERS, *rules.CREDENTIAL_MARKERS)


def strings(value, skip=()):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in skip:
                continue
            yield str(key)
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, str):
        yield value


def values(document, path=""):
    if isinstance(document, dict):
        for key, item in document.items():
            yield from values(item, path + "." + key)
    elif isinstance(document, list):
        for item in document:
            yield from values(item, path + "[]")
    elif isinstance(document, str):
        yield path, document


def key_paths(document, path="", found=None):
    found = set() if found is None else found
    if isinstance(document, dict):
        for key, item in document.items():
            found.add(path + "." + key)
            key_paths(item, path + "." + key, found)
    elif isinstance(document, list):
        for item in document:
            key_paths(item, path + "[]", found)
    return found


def public_text_findings(text, asset_names, hosts=True):
    found = collections.Counter()
    found["laboratory wording"] += len(LAB_WORDS.findall(text))
    for match in DOTTED.finditer(text if hosts else ""):
        token = match.group(0).lower()
        if token in ALLOWED_HOSTS or token in asset_names:
            continue
        found["host name"] += 1
    found["hardware address"] += len(MAC.findall(text))
    for pattern in (IPV4, IPV6):
        for match in pattern.finditer(text):
            try:
                address = ipaddress.ip_address(match.group(0).split("%")[0])
            except ValueError:
                continue
            if not any(address in network for network in ALLOWED_NETWORKS):
                found["network address"] += 1
    return found


def vendor_kind(name, document):
    if name.endswith(".cdx.json") and isinstance(document, dict) and document.get("bomFormat") == "CycloneDX":
        return "cdx"
    if name.endswith("-grype.json") and isinstance(document, dict) and isinstance(document.get("matches"), list) and (document.get("descriptor") or {}).get("name") == "grype":
        return "grype"
    return None


VENDOR_HOST_DIGESTS = set(VENDOR_SCHEMA["vendor_host_sha256"])


def vendor_host(name):
    return name in ALLOWED_HOSTS or hashlib.sha256(name.encode()).hexdigest() in VENDOR_HOST_DIGESTS


PRIVATE_SUFFIXES = set(VENDOR_SCHEMA["private_suffixes"])


def advisory_host(name):
    # Vulnerability records come from the scanner database, not from our hosts: a public DNS name is
    # accepted there, a single label or a private-use suffix (lan, home, internal, ...) is not.
    labels = name.rstrip(".").split(".")
    return vendor_host(name) or (len(labels) > 1 and labels[-1] not in PRIVATE_SUFFIXES)
IDENTIFIER_SUFFIXES = set(VENDOR_SCHEMA["identifier_suffixes"])


ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|U([0-9a-fA-F]{8}))")
DECODE_LIMIT = 8
BASE64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{8,}={0,2}(?![A-Za-z0-9+/_=-])")
BASE64_CANDIDATE_LIMIT = 64 * 1024
DECODE_BYTES_LIMIT = 128 * 1024
OPAQUE_TEXT_RUN = re.compile(rb"[\x20-\x7e]{8,}")


def unescaped(text):
    def character(match):
        code = int(match.group(1) or match.group(2) or match.group(3), 16)
        return chr(code) if code < 0x110000 else ""
    return urllib.parse.unquote(ESCAPE.sub(character, text))


def base64_text(token):
    if len(token) % 4 == 1 or ("=" in token and len(token) % 4):
        return None
    normalized = token.replace("-", "+").replace("_", "/")
    try:
        raw = base64.b64decode(normalized + "=" * (-len(normalized) % 4), validate=True)
        if base64.b64encode(raw).decode("ascii").rstrip("=") != normalized.rstrip("="):
            return None
    except (binascii.Error, ValueError):
        return None
    raw = raw.replace(b"\x00", b"")
    try:
        return raw.decode("utf-8"), True
    except UnicodeDecodeError:
        runs = OPAQUE_TEXT_RUN.findall(raw)
        return (b"\n".join(runs).decode("ascii"), False) if runs else None


def variants(text, decode_base64=True):
    found = [text]
    seen = {text}
    pending = [(text, 0)]
    decoded_bytes = 0
    index = 0
    while index < len(pending):
        current, depth = pending[index]
        index += 1
        def next_variants():
            decoded = unescaped(current)
            if decoded != current:
                yield decoded, "unusable text escape", False
            if not decode_base64:
                return
            for match in BASE64_CANDIDATE.finditer(current):
                token = match.group(0)
                if len(token) > BASE64_CANDIDATE_LIMIT:
                    yield None, "unusable text encoding", True
                    return
                decoded = base64_text(token)
                if decoded is None:
                    continue
                decoded, textual = decoded
                if not textual or decoded != current:
                    yield decoded, "unusable text encoding", True

        for decoded, failure, is_base64 in next_variants():
            if decoded is None:
                return found, failure
            if decoded in seen:
                continue
            if depth >= DECODE_LIMIT:
                return found, failure
            if is_base64:
                decoded_bytes += len(decoded.encode("utf-8"))
                if decoded_bytes > DECODE_BYTES_LIMIT:
                    return found, "unusable text encoding"
            seen.add(decoded)
            found.append(decoded)
            pending.append((decoded, depth + 1))
    return found, None


def all_variants(texts, found, decode_base64=True):
    result = []
    for text in texts:
        decoded, exceeded = variants(text, decode_base64=decode_base64)
        if exceeded:
            found[exceeded] += 1
        result.extend(decoded)
    return list(dict.fromkeys(result))


def vendor_field_findings(kind, text, asset_names):
    found = collections.Counter()
    advisory = kind.startswith("advisory_")
    allowed_host = advisory_host if advisory else vendor_host
    kind = kind[len("advisory_"):] if advisory else kind
    if kind == "url":
        host = (urllib.parse.urlsplit(text).hostname or "") if URL.fullmatch(text) else None
        if host is None:
            found["vendor value not a URL"] += 1
        elif host and not allowed_host(host.lower()):
            found["host name"] += 1
        return found + public_text_findings(text, asset_names, hosts=False)
    if kind == "email":
        for match in EMAIL.finditer(text):
            if not allowed_host(match.group(0).split("@", 1)[1].lower()):
                found["host name"] += 1
        return found + public_text_findings(EMAIL.sub(" ", text), asset_names)
    if kind == "identifier" and IDENTIFIER.fullmatch(text) is not None:
        for match in DOTTED.finditer(text):
            token = match.group(0).lower()
            if token.rsplit(".", 1)[-1] not in IDENTIFIER_SUFFIXES and not vendor_host(token):
                found["host name"] += 1
        return found + public_text_findings(text, asset_names, hosts=False)
    documented = set(VENDOR_SCHEMA["documented_tokens"])
    for match in DOTTED.finditer(text):
        token = match.group(0).lower()
        if token not in documented and token not in ALLOWED_HOSTS and not (advisory and advisory_host(token)):
            found["host name"] += 1
    return found + public_text_findings(text, asset_names, hosts=False)


def check_file(path, markers, asset_names):
    with open(path, "rb") as stream:
        raw = stream.read()
    text = raw.decode("utf-8")
    found = collections.Counter()
    pieces = [text]
    if name_is_json(path):
        pieces.extend(strings(json.loads(text)))
    decoded = "\n".join(all_variants(pieces, found))
    found["private marker"] += sum(1 for marker in markers if marker.search(decoded))
    found["private path"] += len(PATHS.findall(decoded))
    name = os.path.basename(path)
    if name.endswith(".json"):
        document = json.loads(text)
        kind = vendor_kind(name, document)
        if kind is None:
            found.update(public_text_findings("\n".join(all_variants(strings(document), found, decode_base64=False)), asset_names))
        else:
            schema = VENDOR_SCHEMA[kind]
            found["unexpected vendor field"] += len(key_paths(document) - set(schema["key_paths"]))
            fields = schema["fields"]
            strict = []
            for value_path, value in values(document):
                if value_path in fields:
                    for variant in all_variants([value], found, decode_base64=False):
                        found.update(vendor_field_findings(fields[value_path], variant, asset_names))
                else:
                    strict.append(value)
            found.update(public_text_findings("\n".join(all_variants(strict, found, decode_base64=False)), asset_names))
    else:
        plain = "\n".join(all_variants([text], collections.Counter(), decode_base64=False))
        template = name in source_rules().RELEASE_TEMPLATES
        found.update(public_text_findings(plain, asset_names, hosts=not template))
        if template and source_rules().template_address_error(plain):
            found["template address or host name"] += 1
    return {kind: count for kind, count in found.items() if count}


def name_is_json(path):
    return path.endswith(".json")


# Structure of the signed acceptance set. The privacy checks above apply to every asset directory; the checks below
# apply to a directory that holds an acceptance manifest (or to any directory with --acceptance): the reports that the
# maintainer signs must be the declared ones, belong to one candidate and carry the fields that the release text and
# the vulnerability assessments rely on. A set is checked only together with the release manifest and the checksum
# list that cover it. Findings name the file and the field, never a value: a value read from the acceptance manifest is
# named by its position (reports[N]) unless the directory holds the file of that name.
ACCEPTANCE_MANIFEST = re.compile(r"netops-(\d+\.\d+\.\d+)-acceptance-manifest\.json")
ROW = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
REPORT_FILE = re.compile(r"acceptance-([a-z0-9]+(?:-[a-z0-9]+)*)\.json")
ARCHES = ("amd64", "arm64")
ACTION_ROW = re.compile(r"actions-(amd64|arm64)-(.+)")
ACTION_CONTEXT_FROM = (1, 0, 29)
ACTION_NUMBER = re.compile(r"[1-9][0-9]*")
MAX_ATTEMPT_DIGITS = 4300  # Match the default Python decimal conversion limit in both readers.
STATUSES = ("PASS", "FAIL", "NOT RUN")
HEX64 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
VERSION = re.compile(r"\d+\.\d+\.\d+")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
CLIENT_ROWS = {"codex-cli-e2e": "codex", "claude-code-e2e": "claude"}
CLIENT_NAME = re.compile(r"(\S.*\S) (\d+(?:\.\d+)+)")
CLIENT_IMAGE_NOTE = " (NetOps image "
# Approved client check sets: name, the release versions it is approved for, SHA-256 and the exact checks. A new set,
# or an existing set for another release, is added here by a reviewed commit. Every approved set holds the secret
# gates of the client run.
CLIENT_CHECK_SETS_FILE = os.path.join(HERE, "client-check-sets.json")
CLIENT_REQUIRED_CHECKS = ("secret-scan", "secret-scan-report", "session-client-secret-gate", "session-receipts-secret-gate",
                          "client-overall", "session-overall")
TRANSFER_ROW = "transfer-amd64"
TRANSFER_RUN_ID = re.compile(r"[0-9a-f]{32}")
TransferPair = collections.namedtuple("TransferPair", "source target amd64")
REPOSITORY = "radek-cerny-soukr/netops"
TRANSFER_STEPS = ("source", "export", "import", "start1", "enroll", "roles", "restore", "start2", "artifacts", "cleanup")
TRANSFER_PROTOCOLS = ("source-instance", "target-instance", "start1", "start2", "steps", "results")
BLIND_INSTALL_ROW = re.compile(r"blind-install-([a-z0-9]+)-(amd64|arm64)")
# The checks of a blind installation report, the same eight that the release signing tool requires.
BLIND_INSTALL_CHECKS = ("cosign-verify-blob", "sha256sum-check", "container-healthy", "health-ready", "version-is-candidate",
                        "unauthenticated-401", "mcp-tools-list", "audit-without-token")
PROBE_ROW = re.compile(r"probe-(amd64|arm64)")
OPTIONAL_INSTALLS = {"blind-install-fedora-amd64", "blind-install-debian-arm64"}
# Private procedures contribute only a named result and a hash of the protocol.
RECEIPT_STEPS = {"freeze-tests", "text-review", "blind-install-rehearsal", "task-review",
                 "collection-rehearsal", "live-scenario"}
SCOPE_STEPS = RECEIPT_STEPS | OPTIONAL_INSTALLS | {"clients-full", "probe"}
# Every probe records these measurements, including a documented NOT RUN for any architecture exception.
PROBE_REQUIRED_MEASUREMENTS = ("openssl-library", "site-packages-scan", "openssl-padlock-engine")
PROBE_ARCH_EXCEPTIONS = {"amd64": (), "arm64": ("openssl-padlock-engine",)}
# Engine functional regression rows of the signed set. Releases up to 1.0.17 sign one GitHub Actions report per role
# and architecture (actions-<arch>-engine-<role>). From 1.0.18 the engine regression runs once outside GitHub Actions
# on the exact candidate image index for amd64 and the set signs engine-amd64-<role>; the Admin report is merged from
# its six shards by merge_admin_reports.py. The version of the set selects the rows; a set with rows of the other
# scheme fails.
ENGINE_ROLES = ("core", "helper", "auditor", "admin")
LOCAL_ENGINE_FROM = (1, 0, 18)
LOCAL_ENGINE_ARCHES = ("amd64",)
ANY_ENGINE_ROW = re.compile(r"(?:actions-[a-z0-9]+-engine|engine-[a-z0-9]+)-(?:%s)" % "|".join(ENGINE_ROLES))
ENGINE_BLOCKING_COUNTS = ("failed", "error", "skipped", "deselected", "xfailed")
# The merged Admin report (1.0.18 on) proves the coverage of its shards in admin_shards, one entry per shard 1 to 6 with
# the identity and the result of the shard; a report of a direct run of the whole Admin role has none and fails.
ADMIN_SHARDS = 6
ADMIN_SHARD_KEYS = ("shard", "candidate_commit", "candidate_image", "architecture", "module_count", "modules_sha256",
                    "counts", "status")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
DOCKER_MODES = ("rootful", "rootless")
STEP3_BRANCHES = ("root", "docker-group", "administrator", "rootless")
STEP5_BRANCHES = ("download", "files-handed")
# A release download is verified with the release signature; the TEST signature exists only in a testing kit, which is
# handed to the tester. Files of a published release may also be handed over and are verified with its signature.
STEP5_SIGNATURES = {"download": ("release",), "files-handed": ("test", "release")}
STEP6_BRANCHES = ("same-host", "other-machines")
DIGEST_METHODS = {"manifest-descriptor": "platform", "repo-digests": "index"}
HEALTHZ_CODES = {"ok": 200, "degraded": 200, "failed": 503}
MISSING = object()


class AcceptanceSet:
    """The signed acceptance set of one release directory: manifests, checksum list and parsed reports."""

    def __init__(self, directory, version, manifest, release, sums, reports, findings, manifest_name=None):
        self.directory, self.version, self.manifest, self.release = directory, version, manifest, release
        self.sums, self.reports, self.findings, self.manifest_name = sums, reports, findings, manifest_name

    @property
    def commit(self):
        return self.manifest.get("candidate_commit")

    @property
    def image(self):
        return self.manifest.get("candidate_image")

    def platform_digests(self):
        """Digest of each candidate platform from the release manifest; only well-formed entries."""
        platforms = ((self.release or {}).get("image") or {}).get("platforms")
        if not isinstance(platforms, dict):
            return {}
        digests = {}
        for arch in ARCHES:
            entry = platforms.get(arch)
            if isinstance(entry, dict) and entry.get("platform") == "linux/" + arch \
                    and isinstance(entry.get("digest"), str) and DIGEST.fullmatch(entry["digest"]):
                digests[arch] = entry["digest"]
        return digests

    def platform_findings(self):
        """The release manifest must name a valid, distinct digest for each candidate platform and no other."""
        if self.release is None:
            return []
        platforms = (self.release.get("image") or {}).get("platforms")
        if not isinstance(platforms, dict):
            return ["release manifest has no image.platforms"]
        found = []
        digests = self.platform_digests()
        for arch in ARCHES:
            if arch not in digests:
                found.append("release manifest has no valid digest for platform " + arch)
        if set(platforms) - set(ARCHES):
            found.append("release manifest names a platform that is not a candidate platform")
        if len(set(digests.values())) != len(digests):
            found.append("release manifest gives two platforms the same digest")
        return found


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def read_json(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


def read_sums(path):
    listed = {}
    with open(path, encoding="utf-8") as stream:
        for line in stream.read().splitlines():
            match = re.fullmatch(r"([0-9a-f]{64}) [ *](\S+)", line)
            if match is None or match.group(2) in listed:
                return None
            listed[match.group(2)] = match.group(1)
    return listed


def regular(directory, name):
    return stat.S_ISREG(os.lstat(os.path.join(directory, name)).st_mode)


def load_acceptance_set(directory, names=None):
    """Read and cross-check the acceptance manifest, the release manifest, the checksum list and every report.

    Returns an AcceptanceSet, or None when the directory holds no acceptance manifest. findings is a list of
    (file, kind) pairs; reports maps a row to its parsed report (only reports whose file is the declared one). The
    release manifest and the checksum list are required: without them the set is not the one that is signed."""
    names = sorted(os.listdir(directory)) if names is None else names
    manifests = [name for name in names if ACCEPTANCE_MANIFEST.fullmatch(name)]
    if not manifests:
        return None
    findings = []
    if len(manifests) > 1:
        return AcceptanceSet(directory, None, {}, None, None, {}, [("acceptance", "more than one acceptance manifest")])
    name = manifests[0]
    version = ACCEPTANCE_MANIFEST.fullmatch(name).group(1)
    if not regular(directory, name):
        return AcceptanceSet(directory, version, {}, None, None, {}, [(name, "acceptance manifest is not a regular file")], name)
    try:
        manifest = read_json(os.path.join(directory, name))
    except (OSError, ValueError):
        return AcceptanceSet(directory, version, {}, None, None, {}, [(name, "unreadable acceptance manifest")], name)
    if not isinstance(manifest, dict) or manifest.get("schema") != "netops-acceptance-manifest/1" \
            or not isinstance(manifest.get("candidate_commit"), str) or not COMMIT.fullmatch(manifest["candidate_commit"]) \
            or not isinstance(manifest.get("candidate_image"), str) or not DIGEST.fullmatch(manifest["candidate_image"]) \
            or not isinstance(manifest.get("reports"), list):
        return AcceptanceSet(directory, version, {}, None, None, {}, [(name, "acceptance manifest has an unknown schema or no candidate")], name)
    release = None
    release_name = "netops-%s-manifest.json" % version
    if release_name not in names:
        findings.append((release_name, "release manifest is missing"))
    elif not regular(directory, release_name):
        findings.append((release_name, "release manifest is not a regular file"))
    else:
        try:
            release = read_json(os.path.join(directory, release_name))
        except (OSError, ValueError):
            release = None
        if not isinstance(release, dict) or not isinstance(release.get("source"), dict) or not isinstance(release.get("image"), dict):
            findings.append((release_name, "unreadable release manifest"))
            release = None
        elif release.get("version") != version or release["source"].get("commit") != manifest["candidate_commit"] \
                or release["image"].get("index_digest") != manifest["candidate_image"]:
            findings.append((release_name, "release manifest names another version, commit or image index than the acceptance manifest"))
    sums = None
    sums_name = "netops-%s-SHA256SUMS" % version
    if sums_name not in names:
        findings.append((sums_name, "checksum list is missing"))
    elif not regular(directory, sums_name):
        findings.append((sums_name, "checksum list is not a regular file"))
    else:
        try:
            sums = read_sums(os.path.join(directory, sums_name))
        except (OSError, UnicodeDecodeError):
            sums = None
        if sums is None:
            findings.append((sums_name, "malformed checksum list"))
            sums = {}
    covered = [name] + ([release_name] if release is not None else [])
    reports, declared = {}, set()
    for position, entry in enumerate(manifest["reports"]):
        where = "reports[%d]" % position
        row, file, digest = (entry.get(key) if isinstance(entry, dict) else None for key in ("row", "file", "sha256"))
        if not isinstance(row, str) or not ROW.fullmatch(row):
            findings.append((name, where + ".row: malformed"))
            continue
        if file != "acceptance-%s.json" % row:
            findings.append((name, where + ".file: not the file of its row"))
            continue
        if not isinstance(digest, str) or not HEX64.fullmatch(digest):
            findings.append((name, where + ".sha256: malformed"))
            continue
        if file in declared:
            findings.append((name, where + ".row: declared twice"))
            continue
        declared.add(file)
        if file not in names:
            findings.append((name, where + ": declared report is missing"))
            continue
        if not regular(directory, file):
            findings.append((file, "declared report is not a regular file"))
            continue
        if sha256_file(os.path.join(directory, file)) != digest:
            findings.append((file, "report differs from its acceptance manifest entry"))
            continue
        covered.append(file)
        try:
            report = read_json(os.path.join(directory, file))
        except (OSError, ValueError):
            findings.append((file, "unreadable report"))
            continue
        if not isinstance(report, dict):
            findings.append((file, "report is not a JSON object"))
            continue
        if report.get("candidate_commit") != manifest["candidate_commit"]:
            findings.append((file, "report is not for the candidate commit"))
            continue
        if report.get("candidate_image") != manifest["candidate_image"]:
            findings.append((file, "report is not for the candidate image index"))
            continue
        reports[row] = report
    for file in names:
        if REPORT_FILE.fullmatch(file) and file not in declared:
            findings.append((file, "report is not in the acceptance manifest"))
    if sums is not None:
        for file in covered:
            if sums.get(file) != sha256_file(os.path.join(directory, file)):
                findings.append((file, "not covered by the signed checksum list"))
    return AcceptanceSet(directory, version, manifest, release, sums, reports, findings, name)


# The signing image uses Unicode 15 casing. OrdinalIgnoreCase leaves dotless i
# and long s alone, as well as letters that only gained capitals in Unicode 16/17.
ORDINAL_UNCHANGED = {
    0x0131, 0x017F, 0x019B, 0x0264, 0x1C8A, 0xA7CD, 0xA7CF, 0xA7D3, 0xA7D5, 0xA7DB,
    *range(0x10D70, 0x10D86), *range(0x16EBB, 0x16ED4),
}


def ordinal_ignore_case_key(name):
    """Match .NET OrdinalIgnoreCase without expanding or normalizing JSON names."""
    if name.isascii():
        return name.upper()
    result = []
    for char in name:
        upper = char if ord(char) in ORDINAL_UNCHANGED else char.upper()
        if len(upper) > 1:
            # Greek letters with iota subscript have a single-code-point title
            # form matching their simple uppercase. Other expansions stay distinct.
            title = char.title()
            upper = title if len(title) == 1 else char
        result.append(upper)
    return "".join(result)


def invalid_report_keys(value):
    """PowerShell cannot represent empty or case-conflicting JSON property names."""
    if isinstance(value, dict):
        return ("" in value or len({ordinal_ignore_case_key(key) for key in value}) != len(value)
                or any(invalid_report_keys(item) for item in value.values()))
    if isinstance(value, list):
        return any(invalid_report_keys(item) for item in value)
    return False


def checks_findings(report):
    checks = report.get("checks")
    if not isinstance(checks, list) or not checks:
        return ["report has no checks"]
    found = []
    names = [check.get("check") if isinstance(check, dict) else None for check in checks]
    if any(not isinstance(item, str) or not item for item in names):
        found.append("check without a name")
    elif len(set(names)) != len(names):
        found.append("check named twice")
    if any(not isinstance(check, dict) or check.get("status") not in STATUSES for check in checks):
        found.append("check with an unknown status")
    return found


def overall_findings(report):
    """A report that states an overall result must not contradict its checks."""
    if "overall" not in report:
        return []
    if report["overall"] not in ("PASS", "FAIL"):
        return ["overall must be PASS or FAIL"]
    if report["overall"] == "PASS" and any(check["status"] != "PASS" for check in report["checks"]):
        return ["overall PASS contradicts a check that did not pass"]
    return []


def report_result(report):
    """Result of a whole report for the release text: its verified overall result, otherwise the result of its checks."""
    if report.get("overall") in ("PASS", "FAIL"):
        return report["overall"]
    statuses = [check.get("status") for check in report["checks"]]
    if "FAIL" in statuses:
        return "FAIL"
    return "PASS" if all(status == "PASS" for status in statuses) else "NOT RUN"


def nonempty(value):
    return isinstance(value, str) and value.strip() != ""


def integer(value):
    return isinstance(value, int) and not isinstance(value, bool)


def actions_findings(suite, report):
    """The six runtime suites count only the statuses that actually occurred."""
    found = []
    if report.get("schema") != f"netops-acceptance-{suite}/1":
        found.append("Actions schema does not match the suite")
    counts = dict(collections.Counter(check["status"] for check in report["checks"]))
    summary = report.get("summary")
    if not isinstance(summary, dict) or summary != counts or not all(integer(value) for value in summary.values()):
        found.append("Actions summary does not match the check statuses and integer counts")
    return found


def action_number(value):
    # The manifest and the runtime writers both record GitHub's positive decimal strings.
    return isinstance(value, str) and ACTION_NUMBER.fullmatch(value) is not None


def actions_context_findings(arch, report, accepted, digests, attempts):
    """Rerunning a failed matrix job can advance one architecture independently of the build."""
    found = []
    if report.get("architecture") != arch:
        found.append("Actions architecture differs from the report row")
    if arch not in digests or report.get("platform_digest") != digests[arch] or digests[arch] == accepted.image:
        found.append("Actions platform_digest is not the signed platform manifest")
    run = field(accepted.release, "build.workflow_run_id")
    if not action_number(run) or report.get("workflow_run_id") != run:
        found.append("Actions workflow_run_id does not match a valid build run")
    if report.get("job") != "runtime":
        found.append("Actions job must be runtime")
    build = field(accepted.release, "build.workflow_run_attempt")
    attempt = report.get("workflow_run_attempt")
    if (not action_number(build) or not action_number(attempt)
            or max(len(build), len(attempt)) > MAX_ATTEMPT_DIGITS
            or (len(attempt), attempt) < (len(build), build)):
        found.append("Actions workflow_run_attempt is invalid or precedes the build")
    elif attempts.setdefault(arch, attempt) != attempt:
        found.append("Actions workflow_run_attempt differs within the architecture")
    return found


def approved_check_sets():
    """The approved client check sets; raises ValueError when the table itself is malformed."""
    table = read_json(CLIENT_CHECK_SETS_FILE)
    sets = table.get("sets") if isinstance(table, dict) and table.get("schema") == "netops-client-check-sets/1" else None
    if not isinstance(sets, dict) or not sets:
        raise ValueError("approved client check sets: unknown schema")
    for name, entry in sets.items():
        if not isinstance(entry, dict):
            raise ValueError("approved client check sets: malformed entry")
        checks = entry.get("checks")
        versions = entry.get("versions")
        if not nonempty(name) or not isinstance(versions, list) or not versions \
                or not all(isinstance(version, str) and VERSION.fullmatch(version) for version in versions) \
                or len(set(versions)) != len(versions) or not isinstance(entry.get("sha256"), str) or not HEX64.fullmatch(entry["sha256"]) \
                or not isinstance(checks, list) or not checks or not all(nonempty(check) for check in checks) \
                or len(set(checks)) != len(checks) or not set(CLIENT_REQUIRED_CHECKS) <= set(checks):
            raise ValueError("approved client check sets: malformed entry")
    return sets


def client_run_dates_required(candidate_version):
    return tuple(map(int, candidate_version.split("."))) >= (1, 0, 15)


def client_report(row, report, candidate_version, check_sets=None):
    """Fields of a client report used by the release addendum; raises ValueError naming the first bad field."""
    check_sets = approved_check_sets() if check_sets is None else check_sets
    if report.get("schema") != "netops-acceptance-client/3":
        raise ValueError("unknown client report schema")
    match = CLIENT_NAME.fullmatch(report.get("client") or "") if isinstance(report.get("client"), str) else None
    if match is None:
        raise ValueError("client is not a name and a version")
    if report.get("client_id") != CLIENT_ROWS[row]:
        raise ValueError("client_id does not match the report row")
    if report.get("client_stub") is not False:
        raise ValueError("client_stub must be JSON false")
    if report.get("fault_injected") != "none":
        raise ValueError("fault_injected must be none")
    if not isinstance(report.get("private_report_sha256"), str) or not HEX64.fullmatch(report["private_report_sha256"]):
        raise ValueError("private_report_sha256 malformed")
    ref = report.get("candidate_image_ref")
    if not isinstance(ref, str) or not ref.endswith("@" + report["candidate_image"]):
        raise ValueError("candidate_image_ref is not the candidate image")
    platform = report.get("platform")
    if not nonempty(platform):
        raise ValueError("platform missing")
    if CLIENT_IMAGE_NOTE in platform:
        platform, note = platform.split(CLIENT_IMAGE_NOTE, 1)
        if note != ref + ")":
            raise ValueError("platform names another image")
    check_set = report.get("check_set")
    if not isinstance(check_set, dict) or not integer(check_set.get("count")) or check_set["count"] < 1 \
            or not nonempty(check_set.get("name")) or not isinstance(check_set.get("sha256"), str) or not HEX64.fullmatch(check_set["sha256"]):
        raise ValueError("check_set malformed")
    approved = check_sets.get(check_set["name"])
    if approved is None:
        raise ValueError("check_set.name is not an approved client check set")
    if candidate_version not in approved["versions"]:
        raise ValueError("check_set is not approved for the candidate version")
    if check_set["sha256"] != approved["sha256"]:
        raise ValueError("check_set.sha256 is not the approved value of its check set")
    if check_set["count"] != len(approved["checks"]):
        raise ValueError("check_set.count is not the number of checks of the approved check set")
    problems = checks_findings(report)
    if problems:
        raise ValueError(problems[0])
    checks = report["checks"]
    if len(checks) != check_set["count"]:
        raise ValueError("number of checks differs from check_set.count")
    if [check["check"] for check in checks] != approved["checks"]:
        raise ValueError("checks are not the checks of the approved check set")
    passed = sum(1 for check in checks if check["status"] == "PASS")
    overall = report.get("overall")
    if overall not in ("PASS", "FAIL"):
        raise ValueError("overall must be PASS or FAIL")
    if (overall == "PASS") != (passed == len(checks) and report.get("stopped_at") is None):
        raise ValueError("overall contradicts the checks")
    date = report.get("date", MISSING)
    if date is not MISSING and (not isinstance(date, str) or not DATE.fullmatch(date)):
        raise ValueError("date must be YYYY-MM-DD")
    if client_run_dates_required(candidate_version):
        if date is MISSING:
            raise ValueError("date is required")
        try:
            datetime.date.fromisoformat(date)
        except ValueError as error:
            raise ValueError("date must be a valid calendar day") from error
    return {"row": row, "name": match.group(1), "version": match.group(2), "platform": platform.strip(), "passed": passed,
            "total": len(checks), "overall": overall, "date": None if date is MISSING else date, "check_set": check_set["name"]}


def client_set_findings(clients):
    """Run dates are consistent in presence, and both clients ran the same check set."""
    found = []
    if len({client["date"] is None for client in clients}) > 1:
        found.append("only some client reports carry a run date")
    if len({client["check_set"] for client in clients}) > 1:
        found.append("the client reports ran different check sets")
    return found


def field(report, path):
    """Value at a dotted path, or MISSING when a key is absent (an explicit null is None)."""
    value = report
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            return MISSING
        value = value[key]
    return value


def blind_install_findings(arch, report, version, platform_digests, index_digest, historical=False):
    """Required fields of a blind installation report (the installation by following only the quickstart).

    historical: the published 1.0.13 reports, which precede the structured fields; only their checks are checked."""
    found = []

    def need(path, test):
        if not test(field(report, path)):
            found.append("blind installation field missing or malformed: " + path)

    names = [check.get("check") for check in report["checks"]]
    if sorted(names) != sorted(BLIND_INSTALL_CHECKS):
        found.append("blind installation checks are not the eight checks of a blind installation")
    for i, check in enumerate(report["checks"]):
        if check["status"] == "PASS" and (not integer(check.get("rc")) or check["rc"] != 0):
            if check["check"] == "audit-without-token":
                found.append("blind installation: audit-without-token PASS requires audit stats rc 0")
            elif not historical:
                found.append(f"blind installation: checks[{i}] PASS requires command rc 0")
    need("protocol_sha256", lambda v: isinstance(v, str) and HEX64.fullmatch(v) is not None)
    if historical:
        need("version", lambda v: v == version)
        need("rehearsal", lambda v: v is False)
        return found + overall_findings(report)
    if report.get("schema") != "netops-acceptance-blind-install/2":
        return found + ["blind installation report without schema netops-acceptance-blind-install/2"]
    need("version", lambda v: v == version)
    need("rehearsal", lambda v: v is False)
    need("overall", lambda v: v in ("PASS", "FAIL"))
    need("host.os", nonempty)
    need("host.os_version", nonempty)
    need("host.architecture", lambda v: v == arch)
    need("host.docker_mode", lambda v: v in DOCKER_MODES)
    need("host.docker_version", nonempty)
    need("step3.branch", lambda v: v in STEP3_BRANCHES)
    need("step3.rc", integer)
    for session in ("tty", "no_tty"):
        need("step3.new_session.%s.rc" % session, integer)
        need("step3.new_session.%s.server_version" % session, lambda v: v is None or nonempty(v))
        if field(report, "step3.branch") == "docker-group":
            need("step3.new_session.%s.docker_group" % session, lambda v: isinstance(v, bool))
    need("step5.branch", lambda v: v in STEP5_BRANCHES)
    need("step5.signature", lambda v: v in ("test", "release"))
    need("step5.rc", integer)
    if field(report, "step5.signature") == "test":
        need("step5.release_rc", lambda v: integer(v) and -2**63 <= v < 2**63)
        need("signature_scope", nonempty)
    need("step6.branch", lambda v: v in STEP6_BRANCHES)
    need("step6.rc", integer)
    need("compose.state", nonempty)
    need("compose.health", nonempty)
    need("healthz.http_code", lambda v: integer(v) and 100 <= v <= 599)
    need("healthz.body.status", lambda v: isinstance(v, str) and v in HEALTHZ_CODES)
    need("healthz.body.version", nonempty)
    need("digest_check.method", lambda v: isinstance(v, str) and v in DIGEST_METHODS)
    need("digest_check.expected", lambda v: isinstance(v, str) and DIGEST.fullmatch(v) is not None)
    need("digest_check.running", lambda v: isinstance(v, str) and DIGEST.fullmatch(v) is not None)
    need("digest_check.result", lambda v: v in ("MATCH", "MISMATCH"))
    if "selftest" in report:
        need("selftest.status", lambda v: v in STATUSES)
        for key in ("passed", "failed", "tools_listed", "tools_expected"):
            need("selftest." + key, lambda v: integer(v) and v >= 0)
    if found:
        return found
    if (field(report, "host.docker_mode") == "rootless") != (field(report, "step3.branch") == "rootless"):
        found.append("blind installation: Docker mode contradicts the branch of step 3")
    sessions = report["step3"]["new_session"]
    if any(sessions[s]["rc"] == 0 and sessions[s]["server_version"] is None for s in ("tty", "no_tty")):
        found.append("blind installation: step 3 in a new session exited with 0 but printed no Docker version")
    step5 = report["step5"]
    if step5["signature"] not in STEP5_SIGNATURES[step5["branch"]]:
        found.append("blind installation: the signature of step 5 contradicts its branch")
    if step5["signature"] == "release" and "release_rc" in step5:
        found.append("blind installation: step5.release_rc belongs only to a TEST signature")
    if step5["signature"] == "test" and step5.get("release_rc") == 0:
        found.append("blind installation: the release signature cannot verify a testing kit")
    status, code = report["healthz"]["body"]["status"], report["healthz"]["http_code"]
    if HEALTHZ_CODES[status] != code:
        found.append("blind installation: /healthz status contradicts its HTTP code")
    check = report["digest_check"]
    if (check["result"] == "MATCH") != (check["expected"] == check["running"]):
        found.append("blind installation: digest_check.result contradicts the digests")
    expected = platform_digests.get(arch) if DIGEST_METHODS[check["method"]] == "platform" else index_digest
    if expected is None:
        found.append("blind installation: no signed digest of platform %s to compare" % arch)
    elif check["expected"] != expected:
        found.append("blind installation: digest_check.expected is not the signed digest")
    selftest = report.get("selftest")
    if selftest is not None:
        # Version and the three image roles are four comparisons. tools/list
        # omits Admin only for an installation initialized without that role.
        expected = selftest["tools_expected"]
        if tuple(map(int, version.split("."))) <= (1, 0, 21):
            known_count = expected > 0 and selftest["passed"] > 0
        else:
            tools = 47 if field(report, "healthz.body.roles.admin") == "disabled" else 66
            known_count = expected == tools and selftest["passed"] == 4
        counts_pass = (selftest["failed"] == 0 and known_count
                       and selftest["tools_listed"] == expected)
        counts_nonzero = any(selftest[key] for key in ("passed", "failed", "tools_listed", "tools_expected"))
        if (selftest["status"] == "PASS" and not counts_pass) or (selftest["status"] == "FAIL" and counts_pass) \
                or (selftest["status"] == "NOT RUN" and counts_nonzero):
            found.append("blind installation: selftest.status contradicts its counts")
    success = (report["step3"]["rc"] == 0 and step5["rc"] == 0 and report["step6"]["rc"] == 0
               and all(sessions[s]["rc"] == 0 and nonempty(sessions[s]["server_version"]) for s in ("tty", "no_tty"))
               and all(sessions[s].get("docker_group", True) is True for s in ("tty", "no_tty"))
               and status == "ok" and code == 200 and report["healthz"]["body"]["version"] == version
               and report["compose"]["state"] == "running" and report["compose"]["health"] == "healthy"
               and check["result"] == "MATCH"
               and all(c["status"] == "PASS" for c in report["checks"])
               and (selftest is None or selftest["status"] != "FAIL"))
    if report["overall"] == "PASS" and not success:
        found.append("blind installation: overall PASS contradicts the recorded steps")
    if report["overall"] == "FAIL" and success:
        found.append("blind installation: overall FAIL contradicts the recorded steps, which all succeeded")
    return found


def transfer_pair():
    """Resolve the target and its immediate predecessor in the verified checkout, without importing NetOps."""
    release = Path(HERE)
    init = (release.parent / "src/netops/__init__.py").read_text(encoding="utf-8")
    version = r"1\.0\.(?:0|[1-9][0-9]*)"
    match = re.fullmatch(r'__version__ = "(' + version + r')"\s*', init)
    if not match:
        raise ValueError("invalid product version")
    target = match[1]
    fixtures = release / "tests/fixtures"
    order = read_json(fixtures / "transfer-order.json")
    if not isinstance(order, list):
        raise ValueError("invalid transfer order")
    versions = [field(item, "version") for item in order]
    if (not all(isinstance(v, str) and re.fullmatch(version, v) for v in versions)
            or versions != sorted(set(versions), key=lambda v: int(v.split(".")[-1]))
            or target not in versions[1:]):
        raise ValueError("missing or ambiguous transfer predecessor")
    position = versions.index(target) - 1
    previous = versions[position]
    raw = (fixtures / f"release-{previous}/netops-{previous}-manifest.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != order[position].get("manifest_sha256"):
        raise ValueError("unverified transfer source")
    manifest = json.loads(raw)
    commit = field(manifest, "source.commit")
    name = field(manifest, "image.name")
    index = field(manifest, "image.index_digest")
    amd64 = field(manifest, "image.platforms.amd64.digest")
    if (field(manifest, "schema") != "netops-release-candidate/1" or field(manifest, "product") != "netops"
            or field(manifest, "version") != previous or field(manifest, "source.repository") != REPOSITORY
            or not isinstance(commit, str) or not COMMIT.fullmatch(commit) or name != "ghcr.io/" + REPOSITORY
            or field(manifest, "image.platforms.amd64.platform") != "linux/amd64" or index == amd64
            or not all(isinstance(d, str) and DIGEST.fullmatch(d) for d in (index, amd64))):
        raise ValueError("invalid transfer source manifest")
    return TransferPair((previous, commit, name + "@" + index), target, name + "@" + amd64)


class TransferMeasurementError(ValueError):
    """Only trusted step and field names may appear in public diagnostics."""


# transfer_fixture.prepare seals BACKUP separately from the variable-sized export.
TRANSFER_BACKUP_BYTES = 301


def validate_transfer_measurements(completed, pair, run):
    """Check the ordered steps against transfer_fixture.exercise and the same export throughout."""
    expected = {
        "source": {},
        "export": dict(blocked_export_rc=2),
        "import": dict(missing_key_rc=2, wrong_key_rc=2, repeat_import_rc=2, pending_enrollments=1),
        "start1": dict(instance_starts=1),
        "enroll": dict(enrolled=True),
        "roles": dict(enrolled=True),
        "restore": dict(restored_bytes=TRANSFER_BACKUP_BYTES),
        "start2": dict(instance_starts=2),
        "artifacts": dict(instance_starts=2, sealed_instances=2),
        "cleanup": dict(removed_volume=run),
    }
    for step, body in completed:
        def fail(field):
            raise TransferMeasurementError(f"invalid transfer measurement {step}.{field}")

        try:
            values = json.loads(body)
        except (ValueError, RecursionError):
            fail("log")
        if not isinstance(values, dict):
            fail("log")
        fields = expected[step]
        if step != "cleanup":
            fields.update(version=pair.source[0] if step in ("source", "export") else pair.target,
                          roles=4, devices=1)
            elapsed = values.get("elapsed_ms")
            if not integer(elapsed) or elapsed < 0:
                fail("elapsed_ms")
            fields["elapsed_ms"] = elapsed
        if step == "export":
            size = values.get("export_bytes")
            if not integer(size) or size <= 0:
                fail("export_bytes")
        if step not in ("source", "cleanup"):
            fields.update(export_schema=1, export_bytes=size)
        if step == "roles":
            # helper_read verifies both the started and successful audit events.
            events = values.get("helper_events")
            if not integer(events) or events < 2:
                fail("helper_events")
            fields["helper_events"] = events
        for key, target in fields.items():
            value = values.get(key)
            if type(value) is not type(target) or value != target:
                fail(key)
        if any(values[key] != "[REDACTED]" for key in values.keys() - fields.keys()):
            fail("log")


def transfer_details(checks):
    logs = {item["check"]: item["log"] for item in checks}
    return {
        "source-instance": "\n".join(logs[k] for k in ("source", "export")),
        "target-instance": "\n".join(logs[k] for k in ("import", "enroll", "roles", "restore", "artifacts")),
        "start1": logs["start1"], "start2": logs["start2"],
        "steps": "\n".join(f"{c['check']} rc={c['rc']} {c['status']}" for c in checks),
        "results": "\n".join(c["log_sha256"] for c in checks),
    }


def transfer_findings(accepted, report):
    """Match the collector's pins and the ordered UTF-8 transcripts checked by Get-TransferProblem."""
    try:
        pair = transfer_pair()
    except (OSError, ValueError):
        return ["unverified transfer version or source manifest"]
    origin = tuple(report.get(key) for key in ("from_version", "from_commit", "from_image"))
    if (origin != pair.source or report.get("schema") != "netops-acceptance-transfer/1"
            or report.get("version") != pair.target or report.get("overall") != "PASS"
            or report.get("rehearsal") is not False):
        return ["invalid transfer origin, schema, version or result"]
    for key, pattern in (("run_id", TRANSFER_RUN_ID), ("targets_sha256", HEX64), ("protocol_sha256", HEX64)):
        value = report.get(key)
        if (not isinstance(value, str) or not pattern.fullmatch(value)
                or accepted.manifest.get("transfer_" + key) != value):
            return ["transfer does not match the collected " + key]

    # load_acceptance_set has already matched both candidate fields to the release manifest.
    run, targets = report["run_id"], report["targets_sha256"]
    fields = [*origin, pair.target, accepted.commit, accepted.image, run, targets]
    for kind, key, names in (("step", "checks", TRANSFER_STEPS), ("protocol", "protocols", TRANSFER_PROTOCOLS)):
        items = report.get(key)
        if not isinstance(items, list) or len(items) != len(names):
            return ["incomplete transfer " + kind + " list"]
        for name, item in zip(names, items):
            prefix = f"{kind} {name} {run} {targets}\n"
            log = item.get("log") if isinstance(item, dict) else None
            if (not isinstance(log, str) or not log.startswith(prefix) or not log[len(prefix):].strip()
                    or item.get("check") != name or item.get("status") != "PASS"
                    or not integer(item.get("rc")) or item["rc"] != 0
                    or item.get("log_sha256") != hashlib.sha256(log.encode("utf-8")).hexdigest()):
                return [f"invalid transfer {kind} {name}"]
            fields.append(item["log_sha256"])
    if hashlib.sha256("\n".join(fields).encode("utf-8")).hexdigest() != report["protocol_sha256"]:
        return ["transfer protocol digest mismatch"]
    completed = [(item["check"], item["log"].split("\n", 1)[1]) for item in report["checks"]]
    try:
        validate_transfer_measurements(completed, pair, run)
    except TransferMeasurementError as error:
        return [str(error)]
    details = transfer_details(report["checks"])
    for item in report["protocols"]:
        name = item["check"]
        if item["log"].split("\n", 1)[1] != details[name]:
            return [f"invalid transfer protocol {name}.log"]
    return []


def probe_findings(arch, report, platform_digests):
    """Required fields of an image probe report (OpenSSL and site-packages of one platform image)."""
    found = []

    def need(path, test):
        if not test(field(report, path)):
            found.append("image probe field missing or malformed: " + path)

    if report.get("schema") != "netops-acceptance-probe/1":
        return ["image probe report without schema netops-acceptance-probe/1"]
    need("architecture", lambda v: v == arch)
    need("platform_digest", lambda v: isinstance(v, str) and DIGEST.fullmatch(v) is not None)
    need("python.version", lambda v: isinstance(v, str) and VERSION.fullmatch(v) is not None)
    need("python.site_packages", lambda v: isinstance(v, str) and v.startswith("/") and v.endswith("/site-packages"))
    need("openssl.version", nonempty)
    need("overall", lambda v: v in ("PASS", "FAIL"))
    found.extend(checks_findings(report))
    if found:
        return found
    expected = platform_digests.get(arch)
    if expected is None:
        found.append("image probe: no signed digest of platform %s to compare" % arch)
    elif report["platform_digest"] != expected:
        found.append("image probe is not for the signed platform digest")
    major_minor = ".".join(report["python"]["version"].split(".")[:2])
    if "/python%s/" % major_minor not in report["python"]["site_packages"] + "/":
        found.append("image probe: site-packages is not the path of the probed Python version")
    if any(check["status"] != "PASS" and not nonempty(check.get("detail")) for check in report["checks"]):
        found.append("image probe: a check that did not pass has no explanation")
    measurements = {check["check"] for check in report["checks"]}
    missing = [name for name in PROBE_REQUIRED_MEASUREMENTS if name not in measurements]
    if missing:
        found.append("image probe: required measurements missing: " + ", ".join(missing))
    exceptions = PROBE_ARCH_EXCEPTIONS[arch]
    failed = any(check["status"] == "FAIL" for check in report["checks"])
    not_run = [check["check"] for check in report["checks"] if check["status"] == "NOT RUN"]
    required_not_run = [name for name in not_run if name not in exceptions]
    measured = any(check["status"] == "PASS" for check in report["checks"])
    if required_not_run:
        found.append("image probe: a required measurement did not run")
    success = measured and not failed and not required_not_run and not missing
    if report["overall"] == "PASS" and not success:
        found.append("image probe: overall PASS contradicts the checks")
    if report["overall"] == "FAIL" and success:
        found.append("image probe: overall FAIL contradicts the checks, which all passed or are documented exceptions")
    return found


def local_engine_rows(version):
    """True when the set of this release version signs the local engine rows engine-<arch>-<role>."""
    return tuple(int(part) for part in version.split(".")) >= LOCAL_ENGINE_FROM


def engine_rows(version):
    """The engine regression rows that the signed set of this release version requires, as {row: (arch, role)}."""
    if local_engine_rows(version):
        return {"engine-%s-%s" % (arch, role): (arch, role) for arch in LOCAL_ENGINE_ARCHES for role in ENGINE_ROLES}
    return {"actions-%s-engine-%s" % (arch, role): (arch, role) for arch in ARCHES for role in ENGINE_ROLES}


def valid_engine_counts(counts):
    return (isinstance(counts, dict) and not counts.keys() - {"passed", *ENGINE_BLOCKING_COUNTS}
            and all(integer(value) and value >= 0 for value in counts.values()))


def engine_findings(arch, role, report):
    """A local engine report (1.0.18 on): one role on one architecture, and a PASS only with every selected test passed.

    The candidate commit and image index of the report are checked with every report of the set."""
    found = []
    if report.get("architecture") != arch:
        found.append("engine report: architecture is not " + arch)
    if report.get("role") != role:
        found.append("engine report: role is not " + role)
    checks = report["checks"]
    if [check.get("check") for check in checks] != [role + "-functional-regression"]:
        found.append("engine report: checks are not the single check %s-functional-regression" % role)
    counts = report.get("counts")
    skips = report.get("conditional_skips")
    if not valid_engine_counts(counts):
        found.append("engine report: counts are not test counts")
    elif not isinstance(skips, list):
        found.append("engine report: conditional_skips is not a list")
    elif any(check.get("status") == "PASS" for check in checks) and (
            not counts.get("passed") or any(counts.get(name, 0) for name in ENGINE_BLOCKING_COUNTS) or skips):
        found.append("engine report: PASS without every selected test passed")
    if len(checks) == 1 and any(key in report and report[key] != checks[0]["status"] for key in ("overall", "status")):
        found.append("engine report: result contradicts the role check")
    if "summary" in report:
        summary = report["summary"]
        if (not isinstance(summary, dict) or not all(integer(value) for value in summary.values())
                or summary != dict(collections.Counter(check["status"] for check in checks))):
            found.append("engine report: summary contradicts the role check")
    if "shard" in report or "modules" in report:
        found.append("engine report: a single shard, not the report of the whole role")
    if role == "admin":
        # The proof of shard coverage of a report that is otherwise a whole passed run of the role.
        if not found:
            found.extend(admin_shards_findings(report))
    elif "admin_shards" in report:
        found.append("engine report: admin_shards in the report of role " + role)
    return found


def admin_shards_findings(report):
    """The merged Admin report of merge_admin_reports.py: admin_shards lists shards 1 to 6 in order, each of the
    commit, image index and architecture of the report, with its own modules and every selected test passed, and
    the passed tests of the shards add up to the report."""
    shards = report.get("admin_shards")
    if not isinstance(shards, list) or not shards:
        return ["engine report: no admin_shards, not the merge of the six Admin shards"]
    if len(shards) != ADMIN_SHARDS or any(not isinstance(entry, dict) for entry in shards):
        return ["engine report: admin_shards does not list the %d Admin shards" % ADMIN_SHARDS]
    found = []
    if [entry.get("shard") if integer(entry.get("shard")) else None for entry in shards] != list(range(1, ADMIN_SHARDS + 1)):
        found.append("engine report: admin_shards does not list the shards 1 to %d once each in order" % ADMIN_SHARDS)
    if any(sorted(entry) != sorted(ADMIN_SHARD_KEYS) for entry in shards):
        found.append("engine report: an admin_shards entry does not have exactly the fields " + ", ".join(ADMIN_SHARD_KEYS))
        return found
    identity = ("candidate_commit", "candidate_image", "architecture")
    if any(entry[key] != report.get(key) for entry in shards for key in identity):
        found.append("engine report: an Admin shard of another candidate commit, image index or architecture")
    hashes = [entry["modules_sha256"] for entry in shards]
    if (any(not integer(entry["module_count"]) or entry["module_count"] <= 0 for entry in shards)
            or any(not isinstance(value, str) or not SHA256_HEX.fullmatch(value) for value in hashes)
            or len(set(hashes)) != len(hashes)):
        found.append("engine report: an Admin shard without its own test modules")
    total = 0
    for entry in shards:
        counts = entry["counts"]
        if (entry["status"] != "PASS" or not valid_engine_counts(counts)
                or not counts.get("passed") or any(counts.get(name, 0) for name in ENGINE_BLOCKING_COUNTS)):
            found.append("engine report: Admin shard %s did not pass every selected test" % entry["shard"])
            continue
        total += counts["passed"]
    if not found and report["counts"].get("passed") != total:
        found.append("engine report: passed tests differ from the sum of the Admin shards")
    return found


def acceptance_requirements(release_type):
    """Expand the same release policy as CheckOnly. Inspection keeps the full set."""
    policy = read_json(os.path.join(HERE, "acceptance-sets.json"))
    selected = policy["sets"][policy["release_types"][release_type]]
    checks = {"actions-%s-%s" % (arch, suite): policy["checks"][suite]
              for arch in ARCHES for suite in selected["actions"]}
    rows = set(selected["rows"])
    if "code-review" in rows:
        checks["code-review"] = policy["checks"]["code-review"]
    return rows | checks.keys(), checks


def scope_findings(accepted, rows, clients, release_type):
    """Derive the exact signed rows from the declaration, never from the reports supplied."""
    scope = accepted.manifest.get("scope")
    if not isinstance(scope, dict) or set(scope) != {"mode", "candidate_commit", "steps"} \
            or scope["candidate_commit"] != accepted.commit:
        return ["missing or invalid acceptance scope for the candidate commit"]
    steps = scope["steps"]
    if not isinstance(steps, list) or not all(isinstance(s, str) and s in SCOPE_STEPS for s in steps) \
            or len(set(steps)) != len(steps) or scope["mode"] != ("extended" if steps else "standard"):
        return ["invalid acceptance scope mode or steps"]
    expected, _ = acceptance_requirements(release_type)
    expected.update(set(steps) & (RECEIPT_STEPS | OPTIONAL_INSTALLS))
    if "probe" in steps:
        expected.update("probe-" + arch for arch in ARCHES)
    found = ["required scope report missing: " + row for row in sorted(expected - rows)]
    if rows - expected:
        found.append("report outside declared scope")
    client_set = "netops-client-acceptance/1" if "clients-full" in steps else "netops-client-short/1"
    if any(client["check_set"] != client_set for client in clients):
        found.append("client check set does not match the declared scope")
    return found


def acceptance_findings(accepted, required, historical=False, release_type="major"):
    """Structural findings of the signed acceptance set, as (file, kind) pairs.

    historical: the published 1.0.13 set (see release_addendum.py): its blind installation reports precede the
    structured fields and it has no image probe reports; every other check applies, including its engine rows.
    The engine rows follow the version of the set (engine_rows)."""
    if accepted is None:
        return [("acceptance", "no acceptance manifest")] if required else []
    findings = list(accepted.findings)
    if accepted.version is None or not accepted.manifest:
        return findings
    manifest_name = accepted.manifest_name
    release_name = "netops-%s-manifest.json" % accepted.version
    findings.extend((release_name, kind) for kind in accepted.platform_findings())
    digests = accepted.platform_digests()
    try:
        check_sets = approved_check_sets()
    except (OSError, ValueError):
        check_sets = None
        findings.append(("acceptance", "approved client check sets unreadable"))
    clients = []
    probe_measurements = {}
    attempts = {}
    engines = engine_rows(accepted.version)
    version = tuple(map(int, accepted.version.split(".")))
    if release_type is None:
        # The addendum uses the signed manifest. Earlier releases always used the full set.
        release_type = "major" if version < (1, 0, 25) else field(accepted.release, "release_type")
        if release_type not in ("minor", "major"):
            return findings + [(release_name, "missing or invalid release_type")]
    scoped = version >= (1, 0, 24)
    requires_transfer = version > (1, 0, 22)
    if requires_transfer and (field(accepted.release, "schema") != "netops-release-candidate/1"
                              or field(accepted.release, "product") != "netops"
                              or field(accepted.release, "source.repository") != REPOSITORY
                              or field(accepted.release, "image.name") != "ghcr.io/" + REPOSITORY):
        findings.append((release_name, "invalid transfer candidate manifest or image name"))
    for row, report in sorted(accepted.reports.items()):
        file = "acceptance-%s.json" % row
        if invalid_report_keys(report):
            findings.append((file, "report contains an empty key or keys differing only in case"))
            continue
        if report.get("status", "PASS") != "PASS":
            findings.append((file, "status is not PASS"))
        if row in CLIENT_ROWS:
            if check_sets is None:
                continue
            try:
                clients.append(client_report(row, report, accepted.version, check_sets))
            except ValueError as error:
                findings.append((file, "client report: %s" % error))
            continue
        problems = checks_findings(report)
        if problems:
            findings.extend((file, kind) for kind in problems)
            continue
        action = ACTION_ROW.fullmatch(row)
        if action and not ANY_ENGINE_ROW.fullmatch(row) and (scoped or not historical):
            arch, suite = action.groups()
            findings.extend((file, kind) for kind in actions_findings(suite, report))
            if version >= ACTION_CONTEXT_FROM:
                findings.extend((file, kind) for kind in actions_context_findings(
                    arch, report, accepted, digests, attempts))
        if row == TRANSFER_ROW:
            if not requires_transfer or report.get("version") != accepted.version:
                findings.append((file, "transfer target does not match candidate version"))
                continue
            findings.extend((file, kind) for kind in transfer_findings(accepted, report))
            continue
        if scoped and row in RECEIPT_STEPS:
            digest = report.get("protocol_sha256")
            if not isinstance(digest, str) or not HEX64.fullmatch(digest) \
                    or [c["check"] for c in report["checks"]] != [row]:
                findings.append((file, "invalid scope receipt"))
        install = BLIND_INSTALL_ROW.fullmatch(row)
        if install:
            system = field(report, "host.os")
            if scoped and nonempty(system) and system.split(" ", 1)[0].lower() != install.group(1):
                findings.append((file, "blind installation operating system differs from row"))
            findings.extend((file, kind) for kind in blind_install_findings(
                install.group(2), report, accepted.version, digests, accepted.image, historical and not scoped))
            continue
        if row in engines and local_engine_rows(accepted.version):
            findings.extend((file, kind) for kind in engine_findings(*engines[row], report))
            continue
        probe = PROBE_ROW.fullmatch(row)
        if probe:
            arch = probe.group(1)
            findings.extend((file, kind) for kind in probe_findings(arch, report, digests))
            probe_measurements[arch] = {check["check"] for check in report["checks"]}
            continue
        findings.extend((file, kind) for kind in overall_findings(report))
    if len(clients) == len(CLIENT_ROWS):
        findings.extend((manifest_name, kind) for kind in client_set_findings(clients))
    rows = {entry["row"] for entry in accepted.manifest["reports"]
            if isinstance(entry, dict) and isinstance(entry.get("row"), str)}
    if (scoped or not historical) and len(probe_measurements) == len(ARCHES) \
            and probe_measurements["amd64"] != probe_measurements["arm64"]:
        findings.append((manifest_name, "the image probes of the platforms ran different measurements"))
    if scoped:
        findings.extend((manifest_name, kind) for kind in scope_findings(accepted, rows, clients, release_type))
        return findings
    if requires_transfer:
        if TRANSFER_ROW not in rows:
            findings.append((manifest_name, "required transfer report missing: " + TRANSFER_ROW))
        if "blind-upgrade-amd64" in rows:
            findings.append((manifest_name, "old upgrade is not valid for " + TRANSFER_ROW))
    for row in CLIENT_ROWS:
        if row not in rows:
            findings.append((manifest_name, "required client report missing: " + row))
    if not any(isinstance(row, str) and BLIND_INSTALL_ROW.fullmatch(row) for row in rows):
        findings.append((manifest_name, "no blind installation report"))
    for row in engines:
        if row not in rows:
            findings.append((manifest_name, "required engine report missing: " + row))
    for row in sorted(row for row in rows if isinstance(row, str) and ANY_ENGINE_ROW.fullmatch(row) and row not in engines):
        findings.append((manifest_name, "engine report row of another release scheme: " + row))
    if historical:
        return findings
    for arch in ARCHES:
        if "probe-" + arch not in rows:
            findings.append((manifest_name, "image probe report missing for platform " + arch))
    return findings


def inspect_directory(directory, acceptance=False, historical=False, release_type="major"):
    """Return the parsed acceptance set and the report gate findings as output lines."""
    markers = privacy_rules()
    names = sorted(os.listdir(directory))
    if not names:
        return None, ["FAIL no release assets in the directory"]
    asset_names = {name.lower() for name in names if ASSET_NAME.fullmatch(name)}
    lines = []
    for name in names:
        valid_name = ASSET_NAME.fullmatch(name)
        path = os.path.join(directory, name)
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            lines.append("FAIL %s: not a regular file" % (name if valid_name else "unexpected file name"))
            continue
        if not valid_name:
            lines.append("FAIL unexpected file name (not a release asset name)")
            continue
        if name.endswith(".sigstore.json"):
            continue
        try:
            findings = check_file(path, markers, asset_names)
        except UnicodeDecodeError:
            findings = {"invalid UTF-8": 1}
        except ValueError:
            findings = {"invalid JSON": 1}
        if findings:
            lines.append("FAIL %s: %s" % (name, ", ".join("%s x%d" % item for item in sorted(findings.items()))))
    accepted = None
    try:
        accepted = load_acceptance_set(directory, names)
        structure = acceptance_findings(accepted, acceptance, historical, release_type)
    except (OSError, UnicodeDecodeError, ValueError):
        structure = [("acceptance", "unreadable acceptance set")]
    lines.extend("FAIL %s: %s" % (name, kind) for name, kind in structure)
    return accepted, lines


def gate(directory, acceptance=False, historical=False, release_type="major"):
    """All findings of the report gate for a directory, as output lines without the final verdict."""
    accepted, lines = inspect_directory(directory, acceptance, historical, release_type)
    # Inspection and the release addendum can represent an honest failure.
    # The explicit signing gate also requires a successful result.
    if acceptance and not historical and not lines:
        for row, report in accepted.reports.items():
            result = report_result(report)
            if result != "PASS":
                kind = "overall" if "overall" in report else "release result"
                lines.append("FAIL acceptance-%s.json: %s %s" % (row, kind, result))
        _, required_checks = acceptance_requirements(release_type)
        for row, required in required_checks.items():
            report = accepted.reports.get(row)
            if report is None:
                lines.append("FAIL %s: required report missing: %s" % (accepted.manifest_name, row))
                continue
            names = {check["check"] for check in report["checks"]}
            for missing in sorted(set(required) - names):
                lines.append("FAIL acceptance-%s.json: required check missing: %s" % (row, missing))
    return lines


def main():
    parser = argparse.ArgumentParser(description="Refuse private or laboratory details in public release assets; findings name only the file and the kind")
    parser.add_argument("directory")
    parser.add_argument("--acceptance", action="store_true",
                        help="require the signed acceptance set (acceptance manifest, release manifest, checksum list, client, "
                             "blind installation, transfer-amd64 from the preceding release, declared scope from 1.0.24, engine-amd64-<role> from 1.0.18, the Admin "
                             "row with the admin_shards of merge_admin_reports.py; actions-<arch>-engine-<role> before); a directory with an acceptance manifest is always "
                             "checked this way. Use it for every set that is signed or published.")
    parser.add_argument("--release-type", choices=("minor", "major"),
                        help="select the required report set (required with --acceptance)")
    args = parser.parse_args()
    if args.acceptance and args.release_type is None:
        parser.error("--release-type is required with --acceptance")
    lines = gate(args.directory, args.acceptance, release_type=args.release_type if args.acceptance else "major")
    for line in lines:
        print(line)
    print("report_gate=%s" % ("FAIL" if lines else "PASS"))
    return 1 if lines else 0


if __name__ == "__main__":
    sys.exit(main())
