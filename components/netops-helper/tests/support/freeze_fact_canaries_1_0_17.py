#!/usr/bin/env python3
"""Freeze which network-fact canaries of configuration reads the released 1.0.17 showed.

Runs the configuration read of fact_canaries_config.capture and the response redaction of the release on the
path (``netops_helper`` of the tree before the current one on PYTHONPATH) and writes, per case, the facts its
answer held and the SHA-256 of that answer.  The tests read the output as fixtures/disclosure-strict/
fact-canaries-1.0.17.json; see the PROVENANCE.md there for the command.

  PYTHONPATH=<v1.0.17>/src:<v1.0.17>/components/netops-core/src:<v1.0.17>/components/netops-helper/src \\
      python -B components/netops-helper/tests/support/freeze_fact_canaries_1_0_17.py --release 1.0.17 OUT
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

TESTS = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--release", required=True, help="the release whose sources are on the path")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(TESTS))
    from netops import __version__
    import netops_helper
    from netops_helper.sanitize import redact_response
    from fact_canaries_config import CASES, capture

    if __version__ != args.release:
        raise SystemExit("the path holds NetOps %s, not %s" % (__version__, args.release))
    cases = {}
    for name, platform, body, facts in CASES:
        answer = redact_response(capture(platform, body), ())
        cases[name] = {"platform": platform, "answer_sha256": hashlib.sha256(answer.encode()).hexdigest(),
                       "shown": [fact for fact in facts if fact in answer],
                       "hidden": [fact for fact in facts if fact not in answer]}
    document = {"release": args.release, "helper": str(Path(netops_helper.__file__).parent),
                "inputs": "components/netops-helper/tests/fact_canaries_config.py", "cases": cases}
    args.output.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
