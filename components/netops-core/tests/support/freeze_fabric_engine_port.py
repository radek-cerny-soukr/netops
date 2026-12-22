"""Freeze the Fabric Engine snapshot projections of one source tree over the port-check captures.

Run once with the released 1.0.17 tree and once with the 1.0.19 tree (the standard projection):

    python -B -I freeze_fabric_engine_port.py <label> <source tree> <repository root> <output directory>

``<label>`` is ``v1.0.17`` or ``standard-1.0.19``; the projection code is imported from the source tree (its
``src``, ``components/netops-core/src`` and ``components/netops-helper/src``), the captures are read from the
repository root.  Each capture and query writes ``<capture>.<query>.<label>.jsonl`` and
``<capture>.<query>.<label>.coverage.json``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

CAPTURES = (
    ("snapshot-01-running", "components/netops-core/tests/fixtures/fabric-engine-9.3.1.0/snapshot-01-running.txt",
     ("snapshot", "snapshot_vlan")),
    ("snapshot-01-startup", "components/netops-core/tests/fixtures/fabric-engine-9.3.1.0/snapshot-01-startup.txt",
     ("snapshot",)),
    ("running-vist-smlt-excerpt",
     "components/netops-core/tests/fixtures/fabric-engine-9.3.1.0/running-vist-smlt-excerpt.txt", ("snapshot",)),
    ("running-structure-derived",
     "components/netops-core/tests/fixtures/fabric-engine-9.3.1.0/running-structure-derived.txt", ("snapshot",)),
    ("running-fabric-auto-sense",
     "components/netops-auditor/tests/fixtures/fabric-engine/running-fabric-auto-sense.conf", ("snapshot",)),
    ("running-verbose-4220-fe9330",
     "components/netops-auditor/tests/fixtures/fabric-engine/running-verbose-4220-fe9330.conf", ("snapshot",)),
    ("running-verbose-5320-fe9330",
     "components/netops-auditor/tests/fixtures/fabric-engine/running-verbose-5320-fe9330.conf", ("snapshot",)),
    ("secrets-derived", "components/netops-core/tests/fixtures/disclosure-strict/fabric_engine/secrets-derived.txt",
     ("snapshot",)),
)
LABELS = ("v1.0.17", "standard-1.0.19")


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[0] not in LABELS:
        print(__doc__, file=sys.stderr)
        return 2
    label, tree, root, out = argv[0], Path(argv[1]), Path(argv[2]), Path(argv[3])
    sys.path[:0] = [str(tree / "src"), str(tree / "components/netops-core/src"),
                    str(tree / "components/netops-helper/src")]
    from netops_core.plugins.xt.disclosure import config_fabric_engine_adapter as adapter

    print("adapter:", adapter.__file__)
    out.mkdir(parents=True, exist_ok=True)
    for name, relative, queries in CAPTURES:
        output = (root / relative).read_text(encoding="utf-8")
        for query in queries:
            text, coverage = adapter.project(output, query, transport_complete=True)
            stem = "%s.%s.%s" % (name, query, label)
            (out / (stem + ".jsonl")).write_text(text, encoding="utf-8")
            (out / (stem + ".coverage.json")).write_text(json.dumps(coverage, sort_keys=True, indent=1) + "\n",
                                                         encoding="utf-8")
            print(stem, "records=%d" % text.count("\n"), "unparsed_lines=%s" % coverage.get("unparsed_lines"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
