"""Freeze the EOS port-check outputs of one release over the captures of this directory.

    python3 -B freeze.py --tree <source tree of the release> --release 1.0.17|1.0.19 [--out <directory>]

1.0.17 writes the allowlist projection (``v1.0.17/``, the redactor with ``projection=True``) and the stored
record form (``v1.0.17-record/``, ``projection=False``); 1.0.19 writes the standard text (``standard/``).  A
refused capture writes no file.  The script prints the manifest entries (sha256 of each output or the refusal
reason) as JSON; ``manifest.json`` holds them for the test.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run(redactor_class, data, **options):
    redactor = redactor_class((), "all", **options)
    try:
        redactor.feed(data)
        content, unused_hidden, count = redactor.finish()
    except Exception as exc:  # the release refuses the capture: record the reason only
        return None, getattr(exc, "reason", type(exc).__name__)
    return b"".join(content.chunks), count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tree", required=True)
    parser.add_argument("--release", required=True, choices=("1.0.17", "1.0.19"))
    parser.add_argument("--out", default=str(HERE))
    args = parser.parse_args()
    tree = Path(args.tree).resolve()
    sys.path[:0] = [str(tree / "src"), str(tree / "components/netops-core/src"),
                    str(tree / "components/netops-helper/src")]
    from netops import __version__
    if __version__ != args.release:
        raise SystemExit("the tree is release %s" % __version__)
    # Both historical releases shipped a complete decoder here. The current plugin grammar
    # would freeze a different policy, so import only after checking the requested release.
    from netops_helper.config_indented import EosStreamRedactor

    views = ({"v1.0.17": {"projection": True}, "v1.0.17-record": {}} if args.release == "1.0.17"
             else {"standard": {}})
    out = Path(args.out)
    manifest = {}
    for capture in sorted((HERE / "captures").glob("*.txt")):
        data = capture.read_bytes()
        entry = manifest.setdefault(capture.name, {"capture": hashlib.sha256(data).hexdigest()})
        for view, options in views.items():
            text, detail = run(EosStreamRedactor, data, **options)
            if text is None:
                entry[view] = {"refused": detail}
                continue
            (out / view).mkdir(exist_ok=True)
            (out / view / capture.name).write_bytes(text)
            entry[view] = {"sha256": hashlib.sha256(text).hexdigest(), "hidden": detail}
    print(json.dumps(manifest, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
