#!/usr/bin/env python3
"""Assemble the files to sign with the release candidate's TEST key."""
import argparse
from pathlib import Path
import re
import shutil
import sys
import tempfile

from report_gate import ASSET_NAME, read_sums, regular, sha256_file


INSTRUCTIONS = Path(__file__).with_name("TESTING-KIT.md")
PUBLIC_KEY = re.compile(
    rb"-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END PUBLIC KEY-----(?:\r?\n)?"
)


def assemble(version, candidate, test_public_key, output):
    if not re.fullmatch(r"1\.0\.[0-9]+", version):
        raise ValueError("version must be 1.0.x")
    if output.exists():
        raise ValueError("output directory already exists")

    prefix = f"netops-{version}-"
    sums_name = prefix + "SHA256SUMS"
    candidate_sums = read_sums(candidate / sums_name)
    required = {"compose.yaml", "env.example", prefix + "manifest.json"}
    if candidate_sums is None or not required.issubset(candidate_sums):
        raise ValueError("candidate checksum list is malformed or missing required files")

    names = set(candidate_sums)
    names.update(path.name for path in candidate.glob("acceptance-*.json"))
    acceptance_manifest = prefix + "acceptance-manifest.json"
    if (candidate / acceptance_manifest).is_file():
        names.add(acceptance_manifest)
    for name in sorted(names):
        if (not ASSET_NAME.fullmatch(name)
                or not (name in required or name.startswith(("acceptance-", prefix)))
                or "SHA256SUMS" in name
                or not regular(candidate, name)):
            raise ValueError(f"invalid candidate asset: {name}")

    key = test_public_key.read_bytes()
    if not PUBLIC_KEY.fullmatch(key):
        raise ValueError("the TEST key input must be a single PEM public key")
    instructions = INSTRUCTIONS.read_text(encoding="utf-8").replace("<VERSION>", version)

    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        kit = Path(temp) / "kit"
        kit.mkdir(mode=0o700)
        checksums = {}
        for name in sorted(names):
            shutil.copyfile(candidate / name, kit / name)
            checksums[name] = sha256_file(kit / name)
            if name in candidate_sums and checksums[name] != candidate_sums[name]:
                raise ValueError(f"candidate checksum mismatch: {name}")
        (kit / "netops-test-signing.pub").write_bytes(key)
        (kit / "TESTING-KIT.md").write_text(instructions, encoding="utf-8")
        checksums["TESTING-KIT.md"] = sha256_file(kit / "TESTING-KIT.md")
        (kit / sums_name).write_text(
            "".join(f"{digest}  {name}\n" for name, digest in sorted(checksums.items())), encoding="utf-8"
        )
        kit.rename(output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--test-public-key", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        assemble(args.version, args.candidate, args.test_public_key, args.output)
    except (OSError, ValueError) as error:
        print(f"testing_kit=failed: {error}", file=sys.stderr)
        return 1
    print(f"testing_kit=assembled: sign netops-{args.version}-SHA256SUMS with the TEST key")
    return 0


if __name__ == "__main__":
    sys.exit(main())
