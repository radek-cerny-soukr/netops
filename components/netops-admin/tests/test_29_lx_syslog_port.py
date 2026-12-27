"""The Linux syslog planner accepts decimal port numbers and rejects invalid ports before writing."""

from dataclasses import replace

import pytest

from netops_admin import execute, plugin_host
from netops_admin.errors import Rejected
from test_linux_admin import DEVICE, device_writes, enrolled, fake, linux_netplan, request, runtime

syslog = plugin_host.lx_layer("plan.syslog")
TARGET = "192.0.2.50"
PORTS = [
    ({}, 514), ({"port": 1}, 1), ({"port": 514}, 514), ({"port": 65535}, 65535),
    ({"port": "1"}, 1), ({"port": "65535"}, 65535), ({"port": "000514"}, 514),
    ({"port": "５１４"}, 514), ({"port": "٥١٤"}, 514), ({"port": "0" * 5000 + "514"}, 514),
    ({"port": 0}, None), ({"port": 65536}, None), ({"port": "0"}, None), ({"port": "65536"}, None),
    ({"port": "9" * 5000}, None), ({"port": True}, None), ({"port": ""}, None), ({"port": "X"}, None),
    ({"port": "²"}, None), ({"port": "④"}, None),
]


@pytest.mark.parametrize(("changes", "expected"), PORTS)
def test_port_conversion(changes, expected):
    if expected is None:
        with pytest.raises(Rejected) as caught:
            syslog.syslog_changes(changes)
        assert caught.value.reason_codes == ["linux_request_invalid"]
    else:
        assert syslog.syslog_changes(changes) == {"port": expected, "protocol": "udp"}


@pytest.mark.parametrize(("changes", "expected"), PORTS)
def test_port_in_preview(runtime, fake, changes, expected):
    # The shared request parser already rejects booleans. Check the planner's own refusal too.
    if isinstance(changes.get("port"), bool):
        item = replace(request("syslog-host", "create", TARGET), changes=changes)
    else:
        item = request("syslog-host", "create", TARGET, changes)
    if expected is None:
        with pytest.raises(Rejected) as caught:
            execute.preview(runtime, DEVICE, item)
        assert caught.value.reason_codes == ["linux_request_invalid"]
    else:
        plan = execute.preview(runtime, DEVICE, item)["plan"]
        assert plan["expect"]["port"] == expected
        line = f'*.* action(type="omfwd" target="{TARGET}" port="{expected}" protocol="udp")'
        assert plan["drop_in"]["after"][-1] == line
    assert device_writes(fake) == [] and fake.read(linux_netplan.RSYSLOG_FILE) is None
