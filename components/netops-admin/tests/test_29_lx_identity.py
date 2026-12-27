"""Recheck the Debian release before applying a tested NTP plan."""

import pytest

from netops_admin import execute, gate
from netops_admin.errors import Rejected
from test_linux_admin import DEVICE, clean, device_writes, request
from test_linux_support import debian, enrolled, modes, templates


@pytest.mark.parametrize("changed", [False, True])
def test_debian_version_at_apply(enrolled, changed):
    runtime, fake = enrolled(debian)
    release = fake.path("/etc/os-release")
    original = 'ID=debian\nVERSION_ID="13"\nVERSION="13 (trixie)"\n'
    release.write_text(original)
    item = request("ntp-server", "create", "192.0.2.123")
    with gate.use(modes()):
        preview = execute.preview(runtime, DEVICE, item)
        plan = preview["plan"]
        assert preview["result"] == "ready" and plan["firmware_support"]["status"] == "tested"
        assert (plan["firmware"], plan["network_manager"], plan["family"]) == ("debian 13.7", "networkd", "timesyncd")
        assert device_writes(fake) == [] and fake.read(plan["file"]) is None
        if changed:
            release.write_text(original.replace('VERSION="13', 'VERSION="14'))
            with pytest.raises(Rejected) as refused:
                execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
            assert refused.value.reason_codes == ["linux_system_unknown"]
            assert device_writes(fake) == [] and fake.read(plan["file"]) is None
            assert fake.state["ntp"] == []
        else:
            result = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
            assert result["result"] == "confirmed" and fake.state["ntp"] == [item.key]
    clean(fake)
