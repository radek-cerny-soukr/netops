"""#23 F1: list_findings.since uses the shared Core seconds check (0-59) before conversion, like the Helper inputs."""

import pytest

from netops_auditor import query
from test_query import DEVICE, NOW, TENANT, populated  # noqa: F401


@pytest.mark.parametrize("second", ("59", "60", "61"))
def test_since_accepts_59_and_refuses_60_and_61(populated, second):  # noqa: F811
    since = "2026-09-11T05:59:" + second + "Z"
    if second == "59":
        listing = query.list_findings(populated.store, TENANT, DEVICE, now=NOW, since=since)
        assert listing["run_state"] == query.RUN_PRESENT
        return
    with pytest.raises(query.QueryError) as refused:
        query.list_findings(populated.store, TENANT, DEVICE, now=NOW, since=since)
    assert str(refused.value) == "since must be ISO 8601 UTC %%Y-%%m-%%dT%%H:%%M:%%SZ, got %r" % since
