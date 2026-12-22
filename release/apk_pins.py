"""Check the Alpine package pins of the Dockerfile against APKINDEX of every image architecture.

The Dockerfile pins the upstream version of each package (apk add name~version) and takes the newest revision of it
from the Alpine branch of the base image. Alpine main keeps only the newest revision, so a pin holds while the branch
has some revision of the pinned upstream version. This check reads APKINDEX of every architecture the image is built
for and reports the revision each pin resolves to, or the pins without a matching version.

    python3 -B release/apk_pins.py                     # live APKINDEX from dl-cdn.alpinelinux.org
    python3 -B release/apk_pins.py --index x86_64=APKINDEX.tar.gz --index aarch64=... [--dockerfile PATH]

Exit code: 0 every pin is present for every architecture, 1 a pin is missing or unpinned, 2 unreadable input.
"""
import argparse
import gzip
import io
import re
import sys
import tarfile
from pathlib import Path
from urllib.request import Request, urlopen

DOCKERFILE = Path(__file__).resolve().parents[1] / "Dockerfile"
# Image architectures (release/apk_index.py ARCHES): linux/amd64 and linux/arm64.
ARCHES = ("x86_64", "aarch64")
URL = "https://dl-cdn.alpinelinux.org/alpine/v{branch}/main/{arch}/APKINDEX.tar.gz"


def read_dockerfile(text):
    """Return the Alpine branch of the base image and the apk add arguments as (name, operator, version)."""
    base = re.search(r"^FROM python:[0-9.]+-alpine(\d+\.\d+)@sha256:[0-9a-f]{64} AS base$", text, re.M)
    if not base:
        raise ValueError("unrecognized Alpine base image")
    # Comment lines out (also inside a continued RUN), then join the continued lines.
    joined = re.sub(r"\\\n", " ", re.sub(r"^[ \t]*#[^\n]*\n", "", text, flags=re.M))
    pins = []
    for command in re.findall(r"\bapk add\b([^&;|\n]*)", joined):
        for word in command.split():
            word = word.strip("'\"")
            if word.startswith("-"):
                continue
            match = re.fullmatch(r"([a-z0-9][a-z0-9_.+-]*?)(?:(~|=)([0-9][0-9A-Za-z._]*(?:-r[0-9]+)?))?", word)
            if not match:
                raise ValueError(f"unsupported apk add argument: {word}")
            pins.append(match.groups())
    if not pins:
        raise ValueError("no apk add packages in the Dockerfile")
    return base[1], pins


def parse_index(data, arch):
    """Return {package: [versions]} from APKINDEX.tar.gz bytes (all gzip members: signature and index)."""
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data)), mode="r:") as archive:
        members = [member for member in archive if member.name == "APKINDEX"]
        if len(members) != 1 or not members[0].isfile():
            raise ValueError("missing or ambiguous APKINDEX")
        text = archive.extractfile(members[0]).read().decode("utf-8")
    packages = {}
    for paragraph in text.strip().split("\n\n"):
        fields = dict(line.split(":", 1) for line in paragraph.splitlines() if line[1:2] == ":")
        if not fields.get("P") or not fields.get("V") or fields.get("A") not in (arch, "noarch"):
            raise ValueError(f"incomplete or wrong-architecture APKINDEX entry for {arch}")
        packages.setdefault(fields["P"], []).append(fields["V"])
    return packages


def matches(version, operator, pinned):
    if operator == "=":
        return version == pinned
    # apk fuzzy match: the pinned version is a whole-component prefix (1.37.0 matches 1.37.0-r35, not 1.37.01).
    return version == pinned or (version.startswith(pinned) and version[len(pinned)] in ".-_")


def check(pins, indexes):
    """Return (report lines, failures) for the pins against {arch: packages}."""
    lines, failures = [], 0
    for arch, packages in indexes.items():
        for name, operator, pinned in pins:
            pin = f"{name}{operator or ''}{pinned or ''}"
            if not operator:
                lines.append(f"UNPINNED {arch} {pin}")
                failures += 1
                continue
            found = [version for version in packages.get(name, []) if matches(version, operator, pinned)]
            if found:
                lines.append(f"OK {arch} {pin} -> {' '.join(found)}")
            else:
                lines.append(f"MISSING {arch} {pin} (index: {' '.join(packages.get(name, [])) or 'no package'})")
                failures += 1
    return lines, failures


def download(url):
    with urlopen(Request(url, headers={"Cache-Control": "no-cache"}), timeout=30) as response:
        return response.read()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("--dockerfile", type=Path, default=DOCKERFILE)
    parser.add_argument("--index", action="append", default=[], metavar="ARCH=PATH",
                        help="local APKINDEX.tar.gz for one architecture (all architectures or none)")
    args = parser.parse_args(argv)
    try:
        branch, pins = read_dockerfile(args.dockerfile.read_text(encoding="utf-8"))
        local = dict(item.split("=", 1) for item in args.index)
        if local and set(local) != set(ARCHES):
            raise ValueError(f"--index needs exactly the architectures {' '.join(ARCHES)}")
        indexes = {}
        for arch in ARCHES:
            source = local.get(arch) or URL.format(branch=branch, arch=arch)
            print(f"INDEX {arch} {source}")
            data = Path(source).read_bytes() if arch in local else download(source)
            indexes[arch] = parse_index(data, arch)
    except (OSError, ValueError, tarfile.TarError, EOFError) as error:
        print(f"ERROR {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    lines, failures = check(pins, indexes)
    print("\n".join(lines))
    print(f"FAIL {failures} pin(s) without a matching version" if failures else
          f"OK {len(pins)} pins x {len(indexes)} architectures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
