"""Linux part of the Admin command line; the role keeps the order of the enrollment."""

from __future__ import annotations


def enrolls_without_probe(args) -> bool:
    return args.linux
