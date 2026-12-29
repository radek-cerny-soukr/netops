"""Compare the registered Extreme projection with the Helper for every catalogue query."""

from contextlib import nullcontext
import json
import secrets

import pytest

from netops_core.api import PluginResources
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST
from netops_helper import plugin_host, read_visibility
from netops_helper.query_catalog import READ_QUERIES


@pytest.fixture(scope="module")
def registry():
    return plugin_host.registry()


def query_cases():
    for os in ("exos", "fabric_engine"):
        queries = READ_QUERIES[MANIFEST[os].helper]
        assert queries
        for name in queries:
            yield os, name


@pytest.mark.parametrize("os,query", tuple(query_cases()))
@pytest.mark.parametrize("sample", ("empty", "ordinary", "sensitive", "config", "log"))
def test_xt_read_disclosure(registry, os, query, sample):
    profile = MANIFEST[os].helper
    assert read_visibility.visibility(profile, query) is not None
    # Fabric Engine snapshot queries consume JSON Lines, Switch Engine consumes CLI text.
    record = {"line": 1, "kind": "command", "command": "vlan members", "arguments": ["add", "10", "1/1"], "path": []}
    text = {
        "empty": "",
        "ordinary": "Port 1 up\r\nPort 2 down\r\n",
        "sensitive": "enable ssh2\npassword " + secrets.token_hex(12) + "\n",
        "config": "enable ssh2\n" if os == "exos" else json.dumps(record) + "\n",
        "log": "11/09/2026 01:08:42.12 <Noti:vlan.msgs.portLinkStateDown> Msg from Slot 2 : Port 2:1 link down\n",
    }[sample]
    expected = read_visibility.project(profile, query, text)
    operation = Operation(Role.HELPER, os, "disclosure")
    with registry.pin(operation, nullcontext(PluginResources("device"))) as project:
        actual = project(plugin_host.Disclosure(query, text))
    if actual != expected:
        pytest.fail("Extreme projection differs from the Helper", pytrace=False)
