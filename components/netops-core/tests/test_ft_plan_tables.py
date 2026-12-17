"""FortiOS table hooks available before the complete registry is assembled."""
import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.identity import fortios
from netops_core.plugins.ft.plan import fortios_tab_admin as admin
from netops_core.plugins.ft.plan import fortios_tab_policy as policy
from netops_core.plugins.ft.plan import fortios_tab_webfilter as web


def test_admin_changes_and_unrestricted_family():
    slots = admin.slot_changes({"trusted": ["192.0.2.0/24"]})
    assert slots == {"trusthost1": "192.0.2.0 255.255.255.0",
                     **{f"trusthost{i}": None for i in range(2, 11)}}
    with pytest.raises(Rejected) as error:
        admin.slot_changes({"trusted": ["0.0.0.0/1", "128.0.0.0/1"]})
    assert error.value.reason_codes == ["fortios_admin_scope"]
    assert error.value.reasons == ["the proposed trusthost prefixes cover an entire address family"]


def test_removing_last_trusthost_requires_undo():
    before = {"trusthost1": "192.0.2.0 255.255.255.0"}
    args = (None, None, "update", "example", before, {}, {}, None)
    with pytest.raises(Rejected) as error:
        admin.snap_prechecks(*args, undo=False)
    assert error.value.reason_codes == ["fortios_trusthost_unrestricted"]
    assert admin.snap_prechecks(*args, undo=True) == []


def test_api_prediction_round_trip():
    tree = fortios.Node((), 0)
    predict = admin.TABLES["system api-user"].predict
    after = {"trusted-ipv4": "192.0.2.1", "accprofile": "reader"}
    predict(tree, {"key": "report", "predicted": {"after": after}})
    assert admin.api_state(tree.section("system api-user").entries["report"]) == after
    predict(tree, {"key": "report", "predicted": {"after": None}})
    assert tree.section("system api-user") is None


def test_onetime_schedule_order_and_leap_day():
    check = policy.TABLES["firewall schedule onetime"].prechecks

    def reasons(end):
        after = {"start": "12:00 2028/02/29", "end": end}
        return check(None, None, "create", "window", None, after, {}, None, False)

    assert reasons("12:01 2028/02/29") == []
    assert reasons("12:00 2028/02/29") == ["end must be later than start"]
    assert reasons("12:01 2029/02/29") == ["start and end must be given as HH:MM YYYY/MM/DD"]


class Snapshot:
    def __init__(self):
        self.root = fortios.parse("""config webfilter urlfilter
    edit 5
        config entries
            edit 1
                set url "example.org"
            next
            edit 2
                set url "example.net"
            next
        end
    next
end
config webfilter profile
    edit "sample"
        config web
            set urlfilter-table 5
        end
    next
end
""")

    def entries(self, table):
        section = self.root.section(table)
        return section.entries if section else None


def test_url_filter_delete_preserves_order_for_undo():
    hooks = web.TABLES["webfilter urlfilter/entries"]
    snapshot = Snapshot()
    assert hooks.readback_command({"key": "5:2"}) == "show webfilter urlfilter 5"
    assert hooks.prechecks(snapshot, None, "delete", "5:2", {}, None, {}, None, False) == []
    with pytest.raises(Rejected) as error:
        hooks.prechecks(snapshot, None, "delete", "5:1", {}, None, {}, None, False)
    assert error.value.reason_codes == ["fortios_webfilter_order"]

    with pytest.raises(Rejected) as error:
        hooks.prechecks(snapshot, None, "delete", "5:2", {"status": "enable"}, None, {}, None, False)
    assert error.value.reason_codes == ["fortios_service_scope"]
    with pytest.raises(Rejected) as error:
        hooks.prechecks(snapshot, None, "create", "5:3", None, {"url": "example.org"}, {}, None, True)
    assert error.value.reason_codes == ["fortios_webfilter_order"]
