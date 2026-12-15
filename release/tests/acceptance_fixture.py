"""Signed acceptance sets for the report gate and release addendum tests.

`fixtures/release-1.0.13` holds the public acceptance assets of the NetOps 1.0.13 GitHub release, byte for byte
(the acceptance and release manifests, the checksum list, its Sigstore bundle and the 26 acceptance reports; the
SBOMs, scans and configuration files are omitted). `AcceptanceDir` copies them into a temporary directory, adds small
stand-ins for the omitted release files (the privacy checks treat a file name that the manifest or the checksum
list mentions as an asset name only when the file is present), lets a test replace or add reports and rewrites the acceptance manifest and the checksum list so that they cover the
changed reports, as the collector does before signing.
"""
import hashlib
import json
import os
import shutil
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RELEASE = os.path.dirname(HERE)
FIXTURE = os.path.join(HERE, "fixtures", "release-1.0.13")
ARCHIVE = os.path.join(HERE, "fixtures", "release-1.0.22")
with open(os.path.join(ARCHIVE, "netops-1.0.22-manifest.json"), encoding="utf-8") as stream:
    published = json.load(stream)
FROM_VERSION = published["version"]
FROM_COMMIT = published["source"]["commit"]
FROM_IMAGE = published["image"]["name"] + "@" + published["image"]["index_digest"]
VERSION = "1.0.13"
COMMIT = "fa791af30eae5dd732cb26f54139f5e69499d3b7"
INDEX = "sha256:d604f31c6d40df77ee6bc546209113f841cc75c1ed4466ec2e73721f2f546a20"
PLATFORMS = {"amd64": "sha256:3af9095ec06347995c8b0b28df4339e2472ce0519e00fb8559fca49affa0a2f7",
             "arm64": "sha256:120cd8915780e3ca2f060fd33da2a63fc50b47491d10c24d71bab940b2815ac8"}
ACCEPTANCE_MANIFEST = "netops-%s-acceptance-manifest.json" % VERSION
SUMS = "netops-%s-SHA256SUMS" % VERSION
BUNDLE = SUMS + ".sigstore.json"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# Synthetic transfer transcript shared by both signing gates.
STEPS = "source export import start1 enroll roles restore start2 artifacts cleanup".split()
PROTOCOLS = "source-instance target-instance start1 start2 steps results".split()
RUN = "1234567890abcdef" * 2
TARGETS = "4" * 64


def transfer(commit, index):
    def record(kind, name):
        log = f"{kind} {name} {RUN} {TARGETS}\ncompleted"
        return dict(check=name, status="PASS", rc=0, log=log, log_sha256=sha256(log.encode()))
    checks = [record("step", name) for name in STEPS]
    protocols = [record("protocol", name) for name in PROTOCOLS]
    fields = [FROM_VERSION, FROM_COMMIT, FROM_IMAGE, "1.0.23", commit, index, RUN, TARGETS]
    digest = sha256("\n".join(fields + [c["log_sha256"] for c in checks + protocols]).encode())
    return dict(schema="netops-acceptance-transfer/1", version="1.0.23", from_version=FROM_VERSION, from_commit=FROM_COMMIT,
                from_image=FROM_IMAGE, run_id=RUN, targets_sha256=TARGETS, protocol_sha256=digest, rehearsal=False,
                overall="PASS", checks=checks, protocols=protocols)


def blind_install(os_name, arch, **changes):
    """A blind installation report with every field that the report gate requires (DK9)."""
    with open(os.path.join(FIXTURE, "acceptance-blind-install-debian-amd64.json"), encoding="utf-8") as stream:
        report = json.load(stream)
    report.update({
        "schema": "netops-acceptance-blind-install/2",
        "host": {"os": os_name, "os_version": "13" if os_name.startswith("Debian") else "44", "architecture": arch,
                 "docker_mode": "rootful", "docker_version": "29.1.3"},
        "step3": {"branch": "docker-group", "rc": 0,
                  "new_session": {"tty": {"rc": 0, "docker_group": True, "server_version": "29.1.3"},
                                  "no_tty": {"rc": 0, "docker_group": True, "server_version": "29.1.3"}}},
        "step5": {"branch": "files-handed", "signature": "test", "rc": 0, "release_rc": 1},
        "step6": {"branch": "same-host", "rc": 0},
        "compose": {"state": "running", "health": "healthy"},
        "healthz": {"http_code": 200, "body": {"status": "ok", "version": VERSION, "roles": {"admin": "running"}}},
        "digest_check": {"method": "manifest-descriptor", "expected": PLATFORMS[arch], "running": PLATFORMS[arch], "result": "MATCH"},
        "selftest": {"status": "PASS", "passed": 4, "failed": 0, "tools_listed": 66, "tools_expected": 66},
    })
    for path, value in changes.items():
        keys = path.split("__")
        target = report
        for key in keys[:-1]:
            target = target[key]
        if value is DELETE:
            del target[keys[-1]]
        else:
            target[keys[-1]] = value
    return report


# Common verdicts for the role, an Admin shard and the input to the merger.
COUNT_CASES = (
    ({}, True), ({"xfailed": 0}, True), ({"xfailed": 1}, False), ({"xfailed": None}, False),
    ({"skipped": None}, False), ({"error": False}, False), ({"unknown": 0}, False),
    ({"xpassed": 1}, False),
)


def install_cases(version, digest):
    for changes, rc in (({}, 0), ({"overall": "FAIL", "step6__rc": 1}, 1),
                        ({"selftest__passed": 1}, 0 if version == "1.0.13" else 1),
                        ({"selftest__tools_expected": 0, "selftest__tools_listed": 0}, 1)):
        report = blind_install("Debian GNU/Linux", "amd64", version=version, healthz__body__version=version,
                               digest_check__expected=digest, digest_check__running=digest, **changes)
        yield str(changes), report, rc
    for value in (1, None, False, DELETE):
        report = blind_install("Debian GNU/Linux", "amd64", version=version, healthz__body__version=version,
                               digest_check__expected=digest, digest_check__running=digest, selftest=DELETE)
        audit = next(c for c in report["checks"] if c["check"] == "audit-without-token")
        if value is DELETE:
            del audit["rc"]
        else:
            audit["rc"] = value
        yield "audit rc missing" if value is DELETE else f"audit rc {value}", report, 1


def probe(arch, **changes):
    """An image probe report of one platform image (DK10)."""
    report = {
        "schema": "netops-acceptance-probe/1", "candidate_commit": COMMIT, "candidate_image": INDEX,
        "architecture": arch, "platform_digest": PLATFORMS[arch],
        "python": {"version": "3.15.2", "site_packages": "/usr/local/lib/python3.15/site-packages"},
        "openssl": {"version": "OpenSSL 3.5.4"},
        "checks": [{"check": "openssl-library", "status": "PASS", "detail": "libssl and libcrypto of the image are loaded"},
                   {"check": "site-packages-scan", "status": "PASS", "detail": "every distribution of the runtime lock is installed"},
                   {"check": "openssl-padlock-engine", "status": "PASS", "detail": "the PadLock engine of OpenSSL loads"}],
        "overall": "PASS",
    }
    if arch == "arm64":
        report["checks"][-1] = {"check": "openssl-padlock-engine", "status": "NOT RUN",
                                "detail": "the PadLock engine is built only for x86 processors"}
    for path, value in changes.items():
        keys = path.split("__")
        target = report
        for key in keys[:-1]:
            target = target[key]
        if value is DELETE:
            del target[keys[-1]]
        else:
            target[keys[-1]] = value
    return report


DELETE = object()
ENGINE_ROLES = ("core", "helper", "auditor", "admin")
# The engine rows of the 1.0.13 to 1.0.17 sets (GitHub Actions, both architectures) and of the sets from 1.0.18
# (one run on the exact candidate image index for amd64 outside GitHub Actions).
ACTIONS_ENGINE_ROWS = tuple("actions-%s-engine-%s" % (arch, role) for arch in ("amd64", "arm64") for role in ENGINE_ROLES)
LOCAL_ENGINE_ROWS = tuple("engine-amd64-%s" % role for role in ENGINE_ROLES)


def admin_shards(report, total=6165):
    """admin_shards of the merged Admin report (merge_admin_reports.py): shards 1 to 6 of the report's candidate and
    architecture, with their own test modules, adding up to total passed tests."""
    return [{"shard": number, "candidate_commit": report.get("candidate_commit"),
             "candidate_image": report.get("candidate_image"), "architecture": report.get("architecture"),
             "module_count": 10 + number, "modules_sha256": sha256(b"admin-shard-%d" % number),
             "counts": {"passed": total // 6 + (1 if number <= total % 6 else 0)}, "status": "PASS"}
            for number in range(1, 7)]


def engine(row, **changes):
    """A local engine report as release/engine_regression.py writes it (the Admin row as merge_admin_reports.py,
    with admin_shards of the report's candidate adding up to its passed tests unless changes give them)."""
    arch, role = row.split("-")[1:]
    passed = {"core": 1618, "helper": 12686, "auditor": 2642, "admin": 6165}[role]
    report = {
        "candidate_commit": COMMIT, "candidate_image": INDEX, "architecture": arch, "role": role,
        "counts": {"passed": passed}, "conditional_skips": [],
        "checks": [{"check": role + "-functional-regression", "status": "PASS",
                    "detail": json.dumps({"passed": passed}) + "; installed source and runtime data bytes verified; "
                              "skipped or deselected tests block acceptance"}],
    }
    for key, value in changes.items():
        if value is DELETE:
            del report[key]
        else:
            report[key] = value
    if role == "admin" and "admin_shards" not in changes:
        counts = report.get("counts")
        total = counts.get("passed") if isinstance(counts, dict) else None
        report["admin_shards"] = admin_shards(report, total if type(total) is int and total > 0 else passed)
    return report


def stand_in(name):
    """Content of an omitted release file; its hash differs from the checksum list, which lists the real file."""
    if name.endswith(".cdx.json"):
        return {"bomFormat": "CycloneDX", "components": []}
    if name.endswith("-grype.json"):
        return {"matches": [], "descriptor": {"name": "grype"}}
    if name.endswith("-gate.json"):
        return {"status": "needs-assessment"}
    if name.endswith("-vulnerability-assessments.json"):
        return []
    if name == "env.example":
        return "NETOPS_PORT=8443\n"
    return "services: {}\n"


class AcceptanceDir:
    def __init__(self, skip=None):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = self._tmp.name
        for name in os.listdir(FIXTURE):
            if name != skip:
                shutil.copyfile(os.path.join(FIXTURE, name), os.path.join(self.path, name))
        with open(os.path.join(FIXTURE, SUMS), encoding="utf-8") as stream:
            listed = [line.split("  ", 1)[1] for line in stream.read().splitlines()]
        for name in listed:
            if name != skip and not os.path.exists(self.file(name)):
                self.write(name, stand_in(name))

    def close(self):
        self._tmp.cleanup()

    def file(self, name):
        return os.path.join(self.path, name)

    def load(self, name):
        with open(self.file(name), encoding="utf-8") as stream:
            return json.load(stream)

    def write(self, name, document):
        with open(self.file(name), "w", encoding="utf-8") as stream:
            stream.write(document if isinstance(document, str) else json.dumps(document, indent=1))

    def remove(self, name):
        os.remove(self.file(name))

    def set_report(self, row, report, sign=True):
        """Write acceptance-<row>.json and, with sign, declare it in the acceptance manifest and the checksum list."""
        name = "acceptance-%s.json" % row
        self.write(name, report)
        if sign:
            self.sign(row)

    def drop_report(self, row):
        name = "acceptance-%s.json" % row
        self.remove(name)
        manifest = self.load(ACCEPTANCE_MANIFEST)
        manifest["reports"] = [entry for entry in manifest["reports"] if entry["row"] != row]
        self.write(ACCEPTANCE_MANIFEST, manifest)
        self.resum(drop=name)

    def sign(self, row, manifest_only=False):
        name = "acceptance-%s.json" % row
        with open(self.file(name), "rb") as stream:
            digest = sha256(stream.read())
        manifest = self.load(ACCEPTANCE_MANIFEST)
        entries = [entry for entry in manifest["reports"] if entry["row"] != row]
        entries.append({"row": row, "file": name, "sha256": digest})
        manifest["reports"] = sorted(entries, key=lambda entry: entry["row"])
        self.write(ACCEPTANCE_MANIFEST, manifest)
        if not manifest_only:
            self.resum()

    def resum(self, drop=None):
        """Rewrite the checksum hashes of the files that are present; keep the lines of omitted release files."""
        lines = []
        with open(self.file(SUMS), encoding="utf-8") as stream:
            listed = [line.split("  ", 1) for line in stream.read().splitlines()]
        names = {name for _, name in listed}
        for name in os.listdir(self.path):
            if name.startswith("acceptance-") and name not in names:
                listed.append(("0" * 64, name))
        for digest, name in sorted(listed, key=lambda item: item[1]):
            if name == drop:
                continue
            if os.path.exists(self.file(name)):
                with open(self.file(name), "rb") as stream:
                    digest = sha256(stream.read())
            lines.append("%s  %s" % (digest, name))
        self.write(SUMS, "\n".join(lines) + "\n")

    def use_local_engine_rows(self):
        """Replace the eight GitHub Actions engine reports with the four local amd64 rows of a 1.0.18 set."""
        manifest = self.load(ACCEPTANCE_MANIFEST)
        manifest["reports"] = [entry for entry in manifest["reports"] if entry["row"] not in ACTIONS_ENGINE_ROWS]
        self.write(ACCEPTANCE_MANIFEST, manifest)
        for row in ACTIONS_ENGINE_ROWS:
            self.remove("acceptance-%s.json" % row)
        for row in LOCAL_ENGINE_ROWS:
            self.set_report(row, engine(row), sign=False)
            self.sign(row, manifest_only=True)
        with open(self.file(SUMS), encoding="utf-8") as stream:
            sums = [line for line in stream.read().splitlines()
                    if line.split("  ", 1)[1] not in {"acceptance-%s.json" % row for row in ACTIONS_ENGINE_ROWS}]
        self.write(SUMS, "\n".join(sums) + "\n")
        self.resum()
        return self

    def complete(self):
        """The 1.0.13 set with the reports that 1.0.14 requires: structured blind installations and image probes."""
        self.set_report("blind-install-debian-amd64", blind_install("Debian GNU/Linux", "amd64"), sign=False)
        self.set_report("blind-install-fedora-amd64", blind_install("Fedora Linux", "amd64"), sign=False)
        self.set_report("probe-amd64", probe("amd64"), sign=False)
        self.set_report("probe-arm64", probe("arm64"), sign=False)
        for row in ("blind-install-debian-amd64", "blind-install-fedora-amd64", "probe-amd64", "probe-arm64"):
            self.sign(row, manifest_only=True)
        self.resum()
        return self
