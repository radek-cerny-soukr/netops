"""Return of an approved downstream switch: only a fresh LLDP entry with the port link up confirms it.

ExtremeXOS 33.7.1.6 keeps the LLDP entry of a neighbor after the link is lost until its TTL of 120 seconds expires
(live X435-8P-4S PoE cycle acceptance of 2026-11-28, fixtures exos_port_poe/x435__lldp-age-series.out). Admin 1.0.14 before this fix
confirmed a PoE cycle of port 3 from that entry 59 seconds before the link of the HP switch came back. The tests run
the real wait of oneshot.OffOn (EXOS, EOS, IOS XE) and of the NX-OS bounce through endpoint_neighbors.ReturnWatch
over fake transports."""

import datetime
import re

import pytest

from fake_exos import fixture
from netops_admin import endpoint_neighbors, plugin_host
from test_downstream_switch_execution import setup
from test_exos_oneshot_endpoints import HP_DETAIL, HP_NEIGHBOR, X435PoweredSwitch, endpoint_request
from test_exos_port_admin_poe import poe_runtime

exec_ios = plugin_host.cisco_layer("adapter.exec_ios")

exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")
exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")

exos_poe = plugin_host.xt_layer("plan.exos_poe")

exec_exos = plugin_host.xt_layer("adapter.exec_exos")

DETAIL = "show lldp port 3 neighbors detailed"
SUMMARY = fixture("x435__lldp-return-summary.out")
SERIES = fixture("x435__lldp-age-series.out")
# Admin journal of that acceptance: on_sent of the PoE cycle and the on_observed state of the defect (15:20:55Z)
ON_SENT = datetime.datetime(2026, 11, 28, 15, 20, 46, tzinfo=datetime.timezone.utc)
ON_OBSERVED = {"class": "class3", "configured": "enabled", "fault": "None", "power": "8.500 W", "state": "delivering"}


def x435_answers(age, *, present=True):
    summary = re.sub(r"(00:00:5E:00:53:32\s+120\s+)\d+", rf"\g<1>{age}", SUMMARY)
    detail = re.sub(r"age \d+ seconds", f"age {age} seconds", HP_DETAIL)
    if not present:
        summary = "".join(line for line in summary.splitlines(keepends=True) if not line.startswith("3 "))
        detail = ""
    return {"show lldp neighbors": summary, DETAIL: detail}


def x435_plan(tmp_path):
    device = X435PoweredSwitch()
    runtime = poe_runtime(tmp_path, device)
    preview = exos_poe.preview(runtime, "sw", endpoint_request("poe-cycle"), action="poe-cycle")
    assert preview["result"] == "ready", preview
    assert preview["port_impact"]["neighbors"][0]["neighbor_class"] == "downstream_switch"
    return {"platform": "exos", "key": preview["key"], "port_impact": preview["port_impact"],
            "oneshot": preview["oneshot"]}


def x435_watch(plan, gap=False):
    return endpoint_neighbors.ReturnWatch(exec_exos.port_neighbors, plan, 0.0, ages=exec_exos.port_neighbor_ages,
                                          gap=gap)


def test_x435_capture_ages_are_read():
    assert exec_exos.port_neighbor_ages({DETAIL: HP_DETAIL}, "3") == [22]
    assert exec_exos.port_neighbor_ages({DETAIL: x435_answers(38)[DETAIL]}, "3") == [38]
    assert exec_exos.port_neighbor_ages({}, "3") is None


@pytest.mark.parametrize("case,link,age,elapsed,expected", [
    # 15:23:07Z capture after the HP switch had returned: link E/A, LLDP age 5-6 s, 141 s after on_sent
    ("fresh", True, 6, 141, True),
    # 15:20:55Z on_observed of the defect: link E/R, the entry kept from before the off step (age 38 s, 9 s after on)
    ("stale", False, 38, 9, False),
    # the same stale entry even if the link were read as up: it is older than the on step
    ("stale-link-up", True, 38, 9, False),
    ("absent", True, None, 141, False),
    ("unreadable-link", None, 6, 141, False),
])
def test_repro_stale_lldp_of_the_x435_acceptance(tmp_path, case, link, age, elapsed, expected):
    """The reproduction of that acceptance as a test: the stale case now answers False."""
    plan = x435_plan(tmp_path)
    texts = x435_answers(age if age is not None else 5, present=age is not None)
    watch = x435_watch(plan)
    restored = exos_poe._action_restored("poe-cycle", None, ON_OBSERVED)
    returned = watch.returned(texts.__getitem__, link, elapsed)
    assert restored is True
    assert (restored and returned) is expected, case
    if case == "absent":
        assert watch.gap


def series_samples():
    """(elapsed since on_sent, link up, LLDP age) pairs of the live age series of port 3."""
    lines = SERIES.splitlines()
    samples, age = [], None
    for header, row in zip(lines[::2], lines[1::2]):
        stamp, command = re.fullmatch(r"\$ (\S+)Z (.+)", header).groups()
        at = datetime.datetime.fromisoformat(stamp).replace(tzinfo=datetime.timezone.utc)
        if command == "show lldp port 3 neighbors":
            age = int(row.split()[4])
        else:
            samples.append(((at - ON_SENT).total_seconds(), row.split()[4] == "A", age))
    return samples


def test_live_age_series_confirms_only_after_link_up_and_a_new_frame(tmp_path):
    plan = x435_plan(tmp_path)
    watch = x435_watch(plan)
    samples = series_samples()
    # E/R with ages 60-100 s (TTL 120 s, no new frame), then link UP at 15:22:01Z and age 7 s
    assert [(link, age) for _, link, age in samples] == [
        (False, 60), (False, 70), (False, 80), (False, 90), (False, 100), (True, 7)]
    decisions = [watch.returned(x435_answers(age).__getitem__, link, elapsed) for elapsed, link, age in samples]
    assert decisions == [False] * 5 + [True]


def test_entry_kept_after_link_up_waits_for_a_new_frame(tmp_path):
    # Right after link up the X435 still shows the entry from before the cycle until the first new LLDP frame.
    watch = x435_watch(x435_plan(tmp_path), gap=True)
    assert not watch.returned(x435_answers(101).__getitem__, True, 76)
    assert watch.returned(x435_answers(2).__getitem__, True, 84)


def test_unreadable_age_confirms_nothing(tmp_path):
    plan = x435_plan(tmp_path)
    texts = x435_answers(5)
    texts[DETAIL] = texts[DETAIL].replace("age 5 seconds", "age unknown")
    for gap in (False, True):
        assert not x435_watch(plan, gap=gap).returned(texts.__getitem__, True, 141)


class StaleLldpX435(X435PoweredSwitch):
    """X435 p3 with the HP switch: the LLDP entry stays while the link is down and ages until a new frame."""

    def __init__(self, link_up_after):
        super().__init__()
        self.pd_seconds = 5
        self.link_up_after = link_up_after
        self.frame = 0.0
        self.on_at = None
        self.detail_reads = []

    def link_up(self):
        if self.on_at is None:
            return len(self.applied_blocks) < 1
        return self.link_up_after is not None and self.uptime >= self.on_at + self.link_up_after

    def age(self):
        if self.on_at is not None and self.link_up():
            first = self.on_at + self.link_up_after + 7  # the first new frame of the HP switch after link up
            if self.uptime >= first:
                return int(self.uptime - first) % 30
        return int(self.uptime - self.frame)

    def answer(self, command):
        if len(self.applied_blocks) == 2 and self.on_at is None:
            self.on_at = self.uptime
        if len(self.applied_blocks) == 0:
            self.frame = self.uptime
        text = super().answer(command)
        if command == "show ports 3 no-refresh" and not self.link_up():
            return text.replace("E     A", "E     R")
        if command in ("show lldp neighbors", DETAIL):
            age = self.age()
            if command == DETAIL:
                self.detail_reads.append((self.uptime, self.link_up(), age))
                return re.sub(r"age \d+ seconds", f"age {age} seconds", text)
            return re.sub(r"(%s\s+\S+\s+120\s+)\d+" % re.escape(HP_NEIGHBOR[0]), rf"\g<1>{age}", text)
        return text


@pytest.mark.parametrize("link_up_after", [None, 75])
def test_x435_poe_cycle_with_a_stale_entry_confirms_only_the_real_return(tmp_path, link_up_after):
    device = StaleLldpX435(link_up_after)
    runtime = poe_runtime(tmp_path, device)
    request = endpoint_request("poe-cycle")
    approved = exos_poe.preview(runtime, "sw", request, action="poe-cycle")
    assert approved["result"] == "ready", approved
    result = exos_poe.apply(runtime, "sw", request, action="poe-cycle", expected_plan_sha256=approved["plan_sha256"])
    assert device.applied_blocks == [["disable inline-power ports 3"], ["enable inline-power ports 3"]]
    steps = [step["step"] for step in result["steps"]]
    # the wait read the entry only with the link up; before the first new frame it was older than the on step
    assert all(link for _, link, _ in device.detail_reads)
    if link_up_after is None:
        assert result["result"] == "unknown", result
        assert result["reason_codes"] == ["action_up_failed"]
        assert "on_observed" not in steps and "on_observed_unverified" in steps
        assert "neighbor_chassis" not in result["cycle"].get("after", {})
    else:
        assert result["result"] == "confirmed", result
        assert result["cycle"]["after"]["neighbor_chassis"] == [HP_NEIGHBOR[0]]
        accepted_at, link, age = device.detail_reads[-1]
        assert link and accepted_at >= device.on_at + link_up_after + 7 and age < accepted_at - device.on_at


@pytest.mark.parametrize("case", ["fresh", "stale"])
def test_eos_bounce_needs_an_entry_younger_than_the_on_step(tmp_path, monkeypatch, case):
    device, runtime, name, port, adapter, req, answers, _, detail, _ = setup("eos", tmp_path, monkeypatch)
    preview = adapter.preview(runtime, name, "port-bounce", req(port))
    assert preview["result"] == "ready", preview
    writer, independent = device.query, device.check_query
    before = len(device.applied_blocks)

    def check(command):
        if command == detail:
            on = len(device.applied_blocks) >= before + 2
            # stale: the entry learned before the off step keeps aging; fresh: a frame right after the on step
            age = 10 if not on else (int(device.uptime) + 300 if case == "stale" else 0)
            return re.sub(r"age \d+ seconds", "age %d seconds" % age, answers[detail])
        if command == "show lldp neighbors":
            return writer(command)
        return independent(command)

    monkeypatch.setattr(device, "check_query", check)
    result = adapter.apply(runtime, name, "port-bounce", req(port), expected_plan_sha256=preview["plan_sha256"])
    assert len(device.applied_blocks) >= before + 2
    if case == "fresh":
        assert result["result"] == "confirmed", (result.get("reason"), result["steps"])
        assert result["cycle"]["after"]["neighbor_chassis"] == ["0000.5e00.53a1"]
    else:
        assert result["result"] == "unknown", result
        assert result["reason_codes"] == ["action_up_failed"]
        assert "neighbor_chassis" not in result["cycle"].get("after", {})


def test_eos_and_junos_ages_are_read():
    from oneshot_endpoint_replay import capture

    eos = capture("eos-lldp-switch")
    assert exec_eos.port_neighbor_ages({"show lldp neighbors ethernet 12 detail": eos}, "Ethernet12") == [10]
    junos = capture("junos-lldp-switch")
    assert exec_junos.port_neighbor_ages({"show lldp neighbors interface ge-0/0/9 | no-more": junos},
                                         "ge-0/0/9") == [24]


@pytest.mark.parametrize("case", ["link-down-after-on", "link-up-throughout", "link-never-up"])
def test_iosxe_poe_cycle_without_an_age_needs_link_down_then_up(tmp_path, monkeypatch, case):
    """IOS XE prints no age: after the on step the wait must read the link down (or the switch absent) first."""
    from test_ios_ios_port_maintenance import cycle

    device, runtime, name, port, _, _, answers, _, detail, _ = setup("iosxe", tmp_path, monkeypatch, tagged=False)
    ios_cycle = plugin_host.cisco_layer("adapter.ios_cycle")

    request = cycle("poe-cycle", port, impact=port)
    preview = ios_cycle.preview(runtime, name, "poe-cycle", request)
    assert preview["result"] == "ready", preview
    assert preview["port_impact"]["neighbors"][0]["neighbor_class"] == "downstream_switch"
    independent = device.check_query
    status = "show interfaces %s status" % port
    on_at = []

    def check(command):
        powered_again = device.was_unpowered and "power inline never" not in device.interface(port)
        if powered_again and not on_at:
            on_at.append(device.uptime)
        if command in answers and command.startswith(("show lldp neighbors", "show cdp neighbors")):
            return answers[command]
        text = independent(command)
        if command == status and powered_again:
            down = (case == "link-never-up" or (case == "link-down-after-on" and device.uptime < on_at[0] + 40))
            if down:
                return text.replace("connected ", "notconnect")
        return text

    monkeypatch.setattr(device, "check_query", check)
    result = ios_cycle.apply(runtime, name, "poe-cycle", request, expected_plan_sha256=preview["plan_sha256"])
    if case == "link-down-after-on":
        assert result["result"] == "confirmed", (result.get("reason"), result["steps"])
        assert device.uptime >= on_at[0] + 40
    else:
        assert result["result"] == "unknown", (result.get("reason"), result["steps"])
        assert result["reason_codes"] == ["action_up_failed"]


def test_cisco_detail_without_age_needs_a_gap():
    from oneshot_endpoint_replay import capture

    plan = {"platform": "ios", "key": "GigabitEthernet1/3", "port_impact": {"neighbors": [{
        "protocol": "lldp", "chassis_id": "0000.5e00.53a1", "system_name": "lab-switch", "capabilities": ["bridge"],
        "neighbor_class": "downstream_switch"}]}}
    answers = {
        "show lldp neighbors": capture("ios-lldp-summary"),
        "show lldp neighbors detail": capture("ios-lldp-switch").replace("Enabled Capabilities: B, R",
                                                                         "Enabled Capabilities: B"),
        "show cdp neighbors": capture("ios-cdp-summary-empty"),
    }
    count, observed = exec_ios.port_neighbors(answers.__getitem__, plan["key"])
    assert count == 1 and observed == plan["port_impact"]["neighbors"]
    watch = endpoint_neighbors.ReturnWatch(exec_ios.port_neighbors, plan, 0.0)
    assert not watch.returned(answers.__getitem__, True, 50)
    assert not watch.returned(answers.__getitem__, False, 52) and watch.gap
    assert not watch.returned(answers.__getitem__, None, 54)
    assert watch.returned(answers.__getitem__, True, 56)
