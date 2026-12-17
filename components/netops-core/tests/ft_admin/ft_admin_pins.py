"""Pinned outputs of released Admin 1.0.23 (486e505bd), including refusal fields."""
from pathlib import Path
import json
import os
import re
from collections import Counter

from ft_parity import canon, digest
from netops_core import __version__

_counts = Counter()
_PINS = json.loads(Path(__file__).with_name("pins.json").read_text())


def pin(value):
    name = os.environ["PYTEST_CURRENT_TEST"].split("::", 1)[1].removesuffix(" (call)")
    index = _counts[name]
    _counts[name] += 1
    key = digest(name)[:16] + "-" + str(index)
    data = canon(value)
    if isinstance(data, dict):
        if "admin_version" in data:
            # Compare the rest of the plan against the unmodified 1.0.23 pins.
            assert data["admin_version"] == __version__
            data["admin_version"] = "1.0.23"
        if "certificate_sha256" in data:
            # Generated ephemeral certificate and its dependent plan hash.
            data.pop("certificate_sha256")
            data.pop("plan_sha256")
        if "console_verified_at" in data and "last_reboot" in data:
            data.pop("console_verified_at")
        if "schema_binding" in data or "archive" in data or "console_verified_at" in data:
            data.pop("plan_sha256", None)
            data.pop("console_verified_at", None)
    normalized = re.sub(r"/pytmp/pytest(?:-\d+)?/[^/\"]+", "<tmp>", json.dumps(data, sort_keys=True))
    assert digest(normalized) == _PINS[name.split("[")[0]][key]
