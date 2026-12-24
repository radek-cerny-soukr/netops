"""NTP servers of systemd-timesyncd: the guarded change, its undo and its refusals."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from netops_admin import execute, plugin_host, readiness
from netops_admin.errors import Rejected
from fake_linux import Killed
from test_linux_admin import (DEVICE, approved, change_is_confirmed_and_undone, clean, device_writes, enrolled, fake,
                              late_edit_is_not_applied, make_runtime, request, runtime)

linux_netplan = plugin_host.lx_layer("plan.common")
lx_reads = plugin_host.lx_layer("adapter.reads")
lx_transaction = plugin_host.lx_layer("adapter.transaction")
ntp = plugin_host.lx_layer("plan.ntp")


def test_each_operation_is_confirmed_and_undone(runtime, fake):
    change_is_confirmed_and_undone(runtime, fake, "ntp-server", "192.0.2.123", {}, linux_netplan.TIMESYNCD_FILE)
    assert not fake.path("/etc/systemd/timesyncd.conf.d").exists()
    assert fake.state["ntp"] == []


def test_ownership_and_family_refusals(runtime, fake):
    fake.update(services={**fake.state["services"], "chrony": "active"})
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ntp-server", "create", "192.0.2.123"))
    assert refused.value.reason_codes == ["linux_family_unsupported"]
    assert device_writes(fake) == []


def test_removing_the_last_ntp_server_needs_endpoint_impact(runtime, fake):
    record = approved(runtime, request("ntp-server", "create", "192.0.2.123"))
    assert record["result"] == "confirmed" and fake.state["ntp"] == ["192.0.2.123"]
    with pytest.raises(Rejected) as refused:
        execute.preview_undo(runtime, record["change_id"], "return it")
    assert refused.value.reason_codes == ["endpoint_impact_required"]


def test_malformed_ipv4_requests_are_refused_before_writing(runtime, fake):
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ntp-server", "create", "192.0.2.999"))
    assert refused.value.reason_codes == ["linux_request_invalid"]
    assert device_writes(fake) == []


def test_an_edit_of_the_other_files_after_the_plan_is_not_applied(runtime, fake):
    late_edit_is_not_applied(runtime, fake, "ntp-server", "192.0.2.123", {}, linux_netplan.TIMESYNCD_FILE,
                             "/etc/systemd/timesyncd.conf", "[Time]\nNTP=192.0.2.99\n")


def test_a_time_change_of_1_0_26_is_recovered(tmp_path, runtime, fake):
    item = request("ntp-server", "create", "192.0.2.123")
    preview = execute.preview(runtime, DEVICE, item)
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    record, = runtime.store.running(DEVICE)
    # the record of 1.0.26: no time service in the expected state, no system name and no network manager in the plan
    expect = {"kind": "ntp", "server": "192.0.2.123", "present": True}
    assert record["linux_change"]["expect"] == expect
    assert record["linux_change"]["restore"] == {**expect, "present": False}
    record["linux_change"].pop("restore_reload")
    record["plan"].pop("network_manager")
    record["plan"]["firmware"] = "24.04.5"
    runtime.store.save(record)
    assert fake.state["ntp"] == ["192.0.2.123"]
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert settled["result"] == "reverted", settled
    assert fake.read(linux_netplan.TIMESYNCD_FILE) is None and fake.state["ntp"] == []
    clean(fake)


@pytest.mark.parametrize(("active", "chrony", "variant"), [
    # Fedora 45 runs chronyd and has no unit chrony; on Ubuntu 26.04 and Debian both names of the one service are active
    (("chronyd",), "active", "chrony"), (("chrony", "chronyd"), "active", "chrony"),
    (("systemd-timesyncd",), "inactive", "timesyncd"), (("systemd-timesyncd", "chrony", "chronyd"), "active", None),
    (("systemd-timesyncd", "chronyd"), "active", None), ((), "inactive", None),
])
def test_the_running_time_service_is_one(runtime, fake, active, chrony, variant):
    names = ("systemd-timesyncd", "chrony", "chronyd")
    fake.update(services={**fake.state["services"], **{name: "active" if name in active else "inactive"
                                                       for name in names}})
    services = lx_reads.services(SimpleNamespace(run=fake.linux_command))
    assert services["chrony"] == chrony and "chronyd" not in services
    assert ntp.variant(services) == variant
    if variant is None:
        with pytest.raises(Rejected) as refused:
            execute.preview(runtime, DEVICE, request("ntp-server", "create", "192.0.2.123"))
        assert refused.value.reason_codes == ["linux_family_unsupported"]
    assert not any("is-enabled" in command for command in fake.log)


def answer(fake, unit, rc, text):
    """systemctl is-active of the unit answers this instead of the simulated service."""
    stub = fake.path("/stub-bin/systemctl")
    real = stub.with_name("systemctl-" + unit)
    stub.rename(real)
    stub.write_text('#!/bin/sh\nif [ "$1:$2" = "is-active:%s" ]; then echo "%s"; exit %d; fi\nexec "%s" "$@"\n'
                    % (unit, text, rc, real))
    stub.chmod(0o755)


@pytest.mark.parametrize(("answers", "chrony", "variant"), [
    # a unit that is not installed: exit status 4, or 3 on Debian 12 and Ubuntu 22.04 (measured)
    ({"chrony": (4, "inactive"), "chronyd": (4, "inactive")}, "inactive", "timesyncd"),
    ({"chrony": (3, "inactive"), "chronyd": (3, "inactive")}, "inactive", "timesyncd"),
    ({"chrony": (3, "failed"), "chronyd": (3, "failed")}, "failed", "timesyncd"),
    # the query itself fails (systemctl cannot reach systemd), answers nothing or contradicts its exit status
    ({"chrony": (1, ""), "chronyd": (1, "")}, "undetermined", None),
    ({"chronyd": (1, "")}, "undetermined", None), ({"chrony": (3, "")}, "undetermined", None),
    ({"chrony": (0, "inactive")}, "undetermined", None), ({"chrony": (3, "activating")}, "undetermined", None),
    ({"chrony": (1, ""), "chronyd": (0, "active")}, "active", None),
    ({"systemd-timesyncd": (1, "")}, "inactive", None),
])
def test_a_failed_query_of_a_time_service_is_no_inactive_service(runtime, fake, answers, chrony, variant):
    for unit, (rc, text) in answers.items():
        answer(fake, unit, rc, text)
    services = lx_reads.services(SimpleNamespace(run=fake.linux_command))
    assert services["chrony"] == chrony and "chronyd" not in services
    assert ntp.variant(services) == variant
    report = readiness.doctor(runtime, DEVICE)["operations"]
    if variant is None:
        # no evidence of a service that is not known
        assert "ntp-server:create" in report["unsupported"] and not [
            name for name in (*report["tested"], *report["untested"]) if name.startswith("ntp-server")]
        with pytest.raises(Rejected) as refused:
            execute.preview(runtime, DEVICE, request("ntp-server", "create", "192.0.2.123"))
        assert refused.value.reason_codes == ["linux_family_unsupported"]
        assert device_writes(fake) == []
    else:
        assert "ntp-server:create@timesyncd" in report["tested"]
        assert execute.preview(runtime, DEVICE, request("ntp-server", "create", "192.0.2.123"))["result"] == "ready"


def test_the_digest_of_a_chrony_change_covers_its_configuration(fake):
    own = "/etc/chrony.d/90-netops.conf"
    change = SimpleNamespace(family="chrony", path=own, extra_files={})
    writer = SimpleNamespace(run=fake.linux_command)
    digests = [lx_transaction.other_files(writer, change)]
    for path in ("/etc/chrony.conf", "/etc/chrony.d/site.conf", "/etc/chrony/chrony.conf",
                 "/etc/chrony/conf.d/site.conf", "/etc/chrony/sources.d/site.sources"):
        fake.path(path).parent.mkdir(parents=True, exist_ok=True)
        fake.path(path).write_text("# " + path + "\n")
        digests.append(lx_transaction.other_files(writer, change))
    assert len(set(digests)) == len(digests)
    fake.path(own).write_text("server 192.0.2.1\n")
    fake.path("/etc/chrony/sources.d/README").write_text("not read\n")
    assert lx_transaction.other_files(writer, change) == digests[-1]
