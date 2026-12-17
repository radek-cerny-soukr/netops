"""Read the Alpine main index for the digest-pinned Python base."""
import gzip
import hashlib
import io
import re
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

ARCHES = {"linux/amd64": "x86_64", "linux/arm64": "aarch64"}
DOCKERFILE = Path(__file__).resolve().parents[1] / "Dockerfile"


def repository(platform, distro):
    base = DOCKERFILE.read_text(encoding="utf-8").partition("\n")[0]
    pin = re.fullmatch(r"FROM python:[0-9.]+-alpine(\d+\.\d+)@sha256:[0-9a-f]{64} AS base", base)
    if not pin or platform not in ARCHES:
        raise ValueError("unrecognized Alpine base or platform")
    version = distro.get("version") if isinstance(distro, dict) else None
    if (not isinstance(version, str) or distro.get("name") != "alpine"
            or not re.fullmatch(re.escape(pin[1]) + r"(?:\.[0-9]+)?", version)):
        raise ValueError("Grype does not confirm the pinned Alpine branch")
    # The official Alpine base supplies these system packages from main.
    return f"v{pin[1]}/main/{ARCHES[platform]}"


def read_index(platform, local, distro):
    location = repository(platform, distro)
    if local is not None:
        data = Path(local).read_bytes()
    else:
        request = Request(f"https://dl-cdn.alpinelinux.org/alpine/{location}/APKINDEX.tar.gz",
                          headers={"Cache-Control": "no-cache"})
        with urlopen(request, timeout=15) as response:
            data = response.read()
        # A mirror update between reads is inconclusive. Keep the finding blocking.
        with urlopen(request, timeout=15) as response:
            if hashlib.sha256(response.read()).digest() != hashlib.sha256(data).digest():
                raise ValueError("APKINDEX checksum mismatch")
    info = {"repository": location, "sha256": hashlib.sha256(data).hexdigest(),
            "downloaded_at": datetime.now(timezone.utc).isoformat(), "source": "local" if local else "https"}

    # Consume all gzip members, including the CRC trailers of the signature and index.
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data)), mode="r:") as archive:
        members = [member for member in archive if member.name == "APKINDEX"]
        if len(members) != 1 or not members[0].isfile():
            raise ValueError("missing or ambiguous APKINDEX")
        text = archive.extractfile(members[0]).read().decode("utf-8")

    packages = {}
    for paragraph in text.strip().split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if len(line) < 2 or line[1] != ":" or line[0] in fields:
                raise ValueError("invalid APKINDEX field")
            fields[line[0]] = line[2:]
        if not fields.get("P") or not fields.get("V") or fields.get("A") not in (ARCHES[platform], "noarch"):
            raise ValueError("incomplete or wrong-architecture APKINDEX entry")
        packages.setdefault(fields["P"], []).append(fields["V"])
    return packages, info


def version_key(version):
    # Only authorize exceptions for the numeric Alpine versions used by these pins.
    # Suffixes, leading-zero components and other ordering rules require review.
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*-r[0-9]+", version):
        raise ValueError("unsupported APK version")
    upstream, revision = version.split("-r")
    parts = upstream.split(".")
    if any(len(part) > 1 and part.startswith("0") for part in parts):
        raise ValueError("ambiguous APK version")
    return tuple(map(int, parts)), int(revision)


def missing_fix(packages, finding):
    available = packages.get(finding["package"])
    fixes = finding["fix_versions"]
    if not available or not isinstance(fixes, list) or not fixes:
        return False
    try:
        fixed = min(map(version_key, fixes))
        return version_key(finding["version"]) < fixed and max(map(version_key, available)) < fixed
    except ValueError:
        return False
