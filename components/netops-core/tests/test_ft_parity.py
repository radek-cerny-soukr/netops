"""The recorded parity hashes must be portable between Python processes."""
import os
from pathlib import Path
import subprocess
import sys

from ft_parity import digest


def test_set_digest_is_independent_of_hash_seed():
    code = """from ft_parity import digest
items = {"west", "east", "south", "north"}
print(digest([items, frozenset(items)]))
"""
    expected = digest([["east", "north", "south", "west"]] * 2)
    for seed in ("1", "42"):
        result = subprocess.check_output(
            [sys.executable, "-B", "-c", code], cwd=Path(__file__).parent,
            env=dict(os.environ, PYTHONHASHSEED=seed), text=True,
        )
        assert result.strip() == expected
