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
# The pytest base temporary directory of this session (conftest.py sets it from tmp_path_factory); the pins replace
# a test's directory below it with <tmp>, whatever --basetemp the runner chose.
basetemp: Path | None = None
# The base temporary directory under which the 1.0.23 outputs were recorded.
RECORDED_BASETEMP = "/pytmp/pytest"


def recorded(path):
    """The path below the base temporary directory of the recording, for values hashed before they are pinned."""
    assert basetemp is not None, "ft_admin conftest.py sets the base temporary directory"
    return re.sub("^" + re.escape(str(basetemp)) + "/", RECORDED_BASETEMP + "/", path)


def uncoded(error, code):
    """The fields of a refusal recorded with unspecified_refusal in 1.0.23, after a check of its code since 1.0.28."""
    assert error.reason_codes == [code]
    return dict(vars(error), reason_codes=["unspecified_refusal"])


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
    assert basetemp is not None, "ft_admin conftest.py sets the base temporary directory"
    below = "(?:" + re.escape(str(basetemp)) + "|" + re.escape(RECORDED_BASETEMP) + ")"
    normalized = re.sub(below + r"/[^/\"]+", "<tmp>", json.dumps(data, sort_keys=True))
    assert digest(normalized) == _PINS[name.split("[")[0]][key]
