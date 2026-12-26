"""FortiOS returns a failed or interrupted change at once; its timed safeguard stays until the return is proven."""
import datetime
import json
import time
from types import SimpleNamespace

import pytest

from approved_apply import approved_apply
from fake_fortios import DeviceRefused, FakeFortiOS
from fake_webhook import FakeFortiOSWebhook
from test_execute import make_runtime, request, steps

from netops_admin import audit, enrollment, execute, plugin_host
from netops_admin.fortinet_execution import exec_fortios, exec_schema_fortios
from netops_core.plugins.ft.adapter import exec_fortios as adapter_steps
from netops_core.plugins.ft.plan import fortios

ADDRESS = "config firewall address"
CREATE = {}
UPDATE = {"op": "update", "key": "spare-host", "changes": {"comment": "two words"}}
DELETE = {"op": "delete", "key": "spare-host", "changes": {}}


class Killed(BaseException):
    pass


class Lab:
    """One change on a simulated FortiGate; its clock is also the clock of the journal."""

    def __init__(self, tmp_path, monkeypatch, fake, change):
        self.device, self.change = fake(), request(**change)
        status = tmp_path / "export-status.json"
        status.write_text(json.dumps({"updated_at": time.time(), "pending": 0}))
        self.runtime = make_runtime(tmp_path, self.device, export_status=str(status))
        self.runtime.notifier = lambda _record: "sent"
        monkeypatch.setattr(audit, "now_utc", lambda: self.device.clock.strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.before, self.started, self.on_inverse = self.objects(), self.device.clock, None
        self.writes = 0
        self.kill = False
        self.device.on_apply = self._applying

    def objects(self):
        # FortiOS gives an address that is created again a new UUID, also when its safeguard does it
        return {name: {key: value for key, value in values.items() if key != "uuid"}
                for name, values in self.device.addresses.items()}

    def _applying(self, fake, lines):
        if not str(lines[0]).startswith(ADDRESS):
            return
        self.writes += 1
        if self.writes == 1 and self.kill:
            fake.on_apply = None
            fake.apply(lines, exec_fortios.prompt_spec(fake.hostname))
            fake.on_apply = self._applying
            raise Killed()
        if self.writes == 2 and self.on_inverse is not None:
            self.on_inverse(fake, lines)

    def interrupted(self):
        self.kill = True
        with pytest.raises(Killed):
            approved_apply(self.runtime, "lab", self.change)
        assert self.objects() != self.before
        return self

    def failed(self):
        """The check account cannot read the object after the write."""
        read = self.device.check_query

        def unreadable(command):
            if self.writes:
                raise RuntimeError("check account unavailable")
            return read(command)

        self.device.check_query = unreadable
        return approved_apply(self.runtime, "lab", self.change)

    def recover(self):
        [record] = execute.recover(self.runtime, "lab")
        return record

    def waited(self):
        return (self.device.clock - self.started).total_seconds()

    def fire(self):
        """The timed return runs now, whatever its trigger says."""
        now, self.device.clock = self.device.clock, datetime.datetime(2099, 1, 1)
        self.device._fire()
        self.device.clock = now

    def clean(self):
        assert self.objects() == self.before
        assert not self.device.stitches and not self.device.triggers and not self.device.actions
        assert not getattr(self.device, "api_users", None) and not getattr(self.device, "accprofiles", None)


@pytest.fixture(params=[FakeFortiOS, FakeFortiOSWebhook], ids=["cli-script", "webhook"])
def make(request, tmp_path, monkeypatch):
    return lambda change=CREATE: Lab(tmp_path, monkeypatch, request.param, change)


@pytest.mark.parametrize("change", [CREATE, UPDATE, DELETE], ids=["create", "update", "delete"])
def test_an_interrupted_change_is_returned_at_once(make, change):
    lab = make(change).interrupted()
    record = lab.recover()
    assert (record["result"], record["reason"]) == ("reverted", "interrupted"), record["steps"]
    names = steps(record)
    assert names.index("revert_now_done") < names.index("safeguard_removed")
    assert lab.waited() < 30 and lab.writes == 2, "the inverse is written once"
    lab.clean()


@pytest.mark.parametrize("change", [CREATE, UPDATE, DELETE], ids=["create", "update", "delete"])
def test_a_failed_change_is_returned_at_once(make, change):
    lab = make(change)
    record = lab.failed()
    assert (record["result"], record["reason"]) == ("reverted", "check identity unavailable"), record["steps"]
    assert "revert_now_done" in steps(record) and lab.waited() < 30 and lab.writes == 2
    lab.clean()


def test_a_change_that_the_device_refused_needs_no_inverse(make):
    lab = make()

    def refuse(fake, lines):
        lab._applying(fake, lines)
        if str(lines[0]).startswith(ADDRESS):
            raise DeviceRefused(0)

    lab.device.on_apply = refuse
    record = approved_apply(lab.runtime, "lab", lab.change)
    assert (record["result"], record["reason"]) == ("reverted", "change failed"), record["steps"]
    assert lab.writes == 1 and lab.waited() < 30
    lab.clean()


@pytest.mark.parametrize("change", [CREATE, UPDATE, DELETE], ids=["create", "update", "delete"])
@pytest.mark.parametrize("order", ["safeguard first", "safeguard first, inverse refused", "inverse first"])
def test_the_safeguard_that_fires_during_the_return_leaves_the_state_before(make, monkeypatch, change, order):
    lab = make(change).interrupted()
    fired = []

    def fire():
        lab.fire()
        fired.append(lab.objects())

    if order == "inverse first":
        removal = exec_fortios.remove_safeguard

        def after_the_inverse(access, record, spec):
            assert lab.writes == 2 and lab.objects() == lab.before
            fire()
            return removal(access, record, spec)

        monkeypatch.setattr(exec_fortios, "remove_safeguard", after_the_inverse)
    else:
        def before_the_inverse(_fake, _lines):
            fire()
            if order.endswith("refused"):
                raise DeviceRefused(1)

        lab.on_inverse = before_the_inverse
    record = lab.recover()
    assert fired == [lab.before], "the timed return ran once and by itself gives the state before"
    assert (record["result"], record["reason"]) == ("reverted", "interrupted"), record["steps"]
    assert lab.waited() < 30 and lab.writes == 2
    lab.clean()


def test_a_refused_inverse_leaves_the_return_to_the_safeguard(make):
    lab = make().interrupted()

    def refused(_fake, _lines):
        raise DeviceRefused(1)

    lab.on_inverse = refused
    record = lab.recover()
    assert (record["result"], record["reason"]) == ("reverted", "interrupted"), record["steps"]
    assert "revert_now_unverified" in steps(record) and lab.waited() >= 180 and lab.writes == 2
    lab.clean()


def test_with_little_time_left_the_safeguard_returns_the_change(make):
    lab = make().interrupted()
    lab.device.advance(180 - exec_fortios.REVERT_NOW_SECONDS + 1)
    record = lab.recover()
    assert (record["result"], record["reason"]) == ("reverted", "interrupted"), record["steps"]
    assert "revert_now_start" not in steps(record) and lab.waited() >= 180 and lab.writes == 1
    lab.clean()


def test_a_foreign_change_stays_and_is_reported(make):
    lab = make()

    def foreign(command, read=lab.device.check_query):
        if lab.writes:
            lab.device.addresses["srv-web"]["comment"] = "someone else"
        return read(command)

    lab.device.check_query = foreign
    record = approved_apply(lab.runtime, "lab", lab.change)
    assert (record["result"], record["reason"]) == ("reverted", "the configuration also changed outside the plan"), record["steps"]
    assert record["differences"] and lab.runtime.store.blocked("lab") is not None
    assert lab.device.addresses["srv-web"]["comment"] == "someone else" and "new-host" not in lab.device.addresses
    assert lab.waited() < 30 and lab.writes == 2


def test_recover_leaves_a_foreign_change_in_place_and_reports_it(make):
    lab = make().interrupted()
    lab.device.addresses["srv-web"]["comment"] = "someone else"
    record = lab.recover()
    assert (record["result"], record["reason"]) == ("reverted", "foreign change"), record["steps"]
    assert record["differences"] and lab.runtime.store.blocked("lab") is not None
    assert lab.device.addresses["srv-web"]["comment"] == "someone else" and "new-host" not in lab.device.addresses
    assert "revert_now_done" in steps(record) and lab.writes == 2, "Admin writes its inverse once"
    assert lab.waited() < 30 and not lab.device.stitches


def test_an_object_that_someone_else_changed_is_not_written_by_admin(make):
    lab = make(UPDATE).interrupted()
    lab.device.addresses["spare-host"]["comment"] = "someone else"
    record = lab.recover()
    assert lab.writes == 1 and "revert_now_unverified" in steps(record) and lab.waited() >= 180


@pytest.mark.parametrize("table", ["system admin", "system accprofile", "system api-user"])
def test_a_change_of_accounts_waits_for_the_safeguard(table):
    def touched(*_args, **_kwargs):
        raise AssertionError("nothing is read or written")

    access = SimpleNamespace(snapshot=touched, apply=touched)
    for adapter, plan in ((exec_fortios, {"table": table}),
                          (exec_schema_fortios, {"schema_plan": {"operations": [{"operation": {"path": table}}]}})):
        assert adapter.revert_now(access, {"plan": plan}, None) is False


class Path:
    """An access whose object is already in its state before."""

    def __init__(self, fail=False):
        self.device, self.logins, self.fail = SimpleNamespace(name="lab"), [], fail

    def snapshot(self):
        return "text"

    def space_fortios_login(self, **options):
        self.logins.append(options)

    def fresh_fortios_query(self, command):
        self.logins.append(command)
        if self.fail:
            raise RuntimeError("no login")


@pytest.mark.parametrize("table", ["system interface", "router static", "router static6", "system sdwan/members"])
def test_a_change_of_the_management_path_needs_a_new_login(table):
    host = SimpleNamespace(engine=SimpleNamespace(verify=lambda *_args, **_kwargs: {"object_matches": True}))

    def returned(access, name):
        return adapter_steps.revert_now(access, {"plan": {"table": name}}, None, host=host)

    access = Path()
    assert returned(access, table) is True
    assert access.logins == [{"fresh": True}, fortios.QUERY_CLOCK]
    with pytest.raises(RuntimeError):
        returned(Path(fail=True), table)
    access = Path()
    assert returned(access, "firewall address") is True and not access.logins


def test_the_enrollment_is_returned_by_its_safeguard_after_a_minute(make):
    lab = make()
    lab.device.on_apply = None
    record = enrollment.run(lab.runtime, "lab", "192.0.2.252/30")
    assert (record["result"], record.get("enrollment")) == ("reverted", "valid"), record["steps"]
    assert record["safeguard"]["seconds"] == 60 and 60 <= lab.waited() < 90
    assert "revert_now_start" not in steps(record), "only the timed return proves the safeguard"
    lab.clean()


@pytest.mark.parametrize("spent, seconds", [(30, 60), (50, 180)])
def test_an_installation_that_uses_up_the_minute_gets_the_configured_countdown_once(make, monkeypatch, spent, seconds):
    lab = make()
    lab.device.device = lab.runtime.config.devices["lab"]
    installed = []

    def slow(fake, lines):
        if any("system automation-stitch" in str(line) for line in lines) and any("edit" in str(line) for line in lines):
            installed.append(sorted(fake.addresses))
            fake.advance(spent)

    lab.device.on_apply = slow
    record = enrollment.run(lab.runtime, "lab", "192.0.2.252/30")
    assert (record["result"], record.get("enrollment")) == ("reverted", "valid"), record["steps"]
    assert record["safeguard"]["seconds"] == seconds
    assert installed == [sorted(lab.before)] * (1 if seconds == 60 else 2), "nothing is written before the new countdown"
    lab.clean()


def test_a_slow_snapshot_counts_into_the_time_the_enrollment_needs(make):
    lab = make()
    lab.device.device = lab.runtime.config.devices["lab"]
    lab.device._fortios_snapshot_seconds = 45
    lab.device.on_apply = None
    record = enrollment.run(lab.runtime, "lab", "192.0.2.252/30")
    assert record.get("enrollment") == "valid" and record["safeguard"]["seconds"] == 180


def test_an_ordinary_change_keeps_the_configured_countdown(make):
    lab = make()
    record = approved_apply(lab.runtime, "lab", lab.change)
    assert record["result"] == "confirmed" and record["safeguard"]["seconds"] == 180
    assert not hasattr(exec_schema_fortios, "ENROLLMENT_SECONDS")
    assert plugin_host.exports("exec_fortios", "fortios").REVERT_NOW_KEEPS_SAFEGUARD is True
