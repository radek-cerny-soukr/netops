#!/usr/bin/env python3
"""Prepare a fresh --check-coverage-dir from successful full suite runs.

Put each suite's .coverage.* files in RAW/<component>/. Helper and Admin
must measure their own package and only netops_core/plugins/ from Core,
as in except_branch_coverage.measure(). Preserve the measured source paths.
"""

import argparse
from pathlib import Path
import shutil

from except_branch_coverage import MODULES, PLUGIN_SUITES


def assemble(raw: Path, destination: Path) -> None:
    shards = {name: sorted((raw / name).glob(".coverage.*")) for name in MODULES}
    for name, files in shards.items():
        if not files:
            raise ValueError(f"no .coverage.* shards in {raw / name}")

    # Never mix this run with stale measurements from an earlier release.
    destination.mkdir()
    for name in shards:
        target = destination / name
        target.mkdir()
        suites = (name, *PLUGIN_SUITES) if name == "netops-core" else (name,)
        for suite in suites:
            for index, shard in enumerate(shards[suite]):
                # Suite names disambiguate identical shard names in Core.
                filename = f".coverage.{suite}.{index}" if name == "netops-core" else shard.name
                shutil.copyfile(shard, target / filename)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", type=Path, help="directory of separate suite measurements")
    parser.add_argument("destination", type=Path, help="new directory for --check-coverage-dir")
    args = parser.parse_args()
    try:
        assemble(args.raw, args.destination)
    except (OSError, ValueError) as error:
        parser.error(str(error))
