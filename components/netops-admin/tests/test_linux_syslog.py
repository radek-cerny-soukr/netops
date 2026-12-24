"""Syslog hosts of rsyslog: the guarded change, its undo, its validation and the file the service loads."""

from __future__ import annotations

import pytest

from fake_linux import Killed
from netops_admin import execute, plugin_host
from netops_admin.errors import Rejected
from test_linux_admin import (DEVICE, approved, change_is_confirmed_and_undone, clean, device_writes, enrolled, fake,
                              late_edit_is_not_applied, make_runtime, request, runtime, undo_change)

linux_netplan = plugin_host.lx_layer("plan.common")


SYSLOG = {"port": 514, "protocol": "udp"}


def test_each_operation_is_confirmed_and_undone(runtime, fake):
    change_is_confirmed_and_undone(runtime, fake, "syslog-host", "192.0.2.50", SYSLOG, linux_netplan.RSYSLOG_FILE)


def test_an_edit_of_the_other_files_after_the_plan_is_not_applied(runtime, fake):
    late_edit_is_not_applied(runtime, fake, "syslog-host", "192.0.2.50", SYSLOG, linux_netplan.RSYSLOG_FILE,
                             "/etc/rsyslog.d/50-local.conf", "*.* /var/log/extra.log\n")


def test_syslog_rule_that_rsyslog_does_not_load_is_not_confirmed(runtime, fake):
    # rsyslog.conf does not include /etc/rsyslog.d; the drop-in is valid and the service active
    conf = fake.path("/etc/rsyslog.conf")
    conf.write_text(conf.read_text().replace("$IncludeConfig", "#$IncludeConfig"))
    record = approved(runtime, request("syslog-host", "create", "192.0.2.50", {"port": 514, "protocol": "udp"}))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_verification_failed"], record
    assert fake.read(linux_netplan.RSYSLOG_FILE) is None
    clean(fake)


@pytest.mark.parametrize(("include", "result"), [(False, "reverted"), (True, "confirmed")])
def test_syslog_is_verified_in_the_configuration_of_the_service(runtime, fake, include, result):
    # finding 8: the service runs rsyslogd -f with another main file; the default rsyslog.conf includes the drop-in
    # but decides nothing
    main = "module(load=\"imuxsock\")\n" + ("$IncludeConfig /etc/rsyslog.d/*.conf\n" if include else "")
    fake.path("/etc/rsyslog-site.conf").write_text(main)
    fake.update(rsyslog_args=" -f /etc/rsyslog-site.conf")
    record = approved(runtime, request("syslog-host", "create", "192.0.2.50", {"port": 514, "protocol": "udp"}))
    assert record["result"] == result, record
    if not include:
        assert record["reason_codes"] == ["linux_verification_failed"]
        assert fake.read(linux_netplan.RSYSLOG_FILE) is None
    assert any("rsyslogd -N1 -f /etc/rsyslog-site.conf -o /dev/stdout" in command for command in fake.check_log)
    clean(fake)


SITE = "/etc/rsyslog-site.conf"


def site(fake):
    """The service loads its own main file; the default one does not exist."""
    fake.path("/etc/rsyslog.conf").rename(fake.path(SITE))
    fake.update(rsyslog_args=" -f " + SITE)


def test_the_configuration_of_the_service_is_checked_before_its_restart(tmp_path, runtime, fake):
    site(fake)
    record = approved(runtime, request("syslog-host", "create", "192.0.2.50", SYSLOG))
    assert record["result"] == "confirmed", record
    assert record["plan"]["reload"] == ["/usr/sbin/rsyslogd -N1 -f " + SITE, "systemctl restart rsyslog"]
    assert undo_change(runtime, record, "192.0.2.50")["result"] == "confirmed"
    assert fake.read(linux_netplan.RSYSLOG_FILE) is None
    # an interrupted change is returned
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, request("syslog-host", "create", "192.0.2.51", SYSLOG))
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert settled["result"] == "reverted" and fake.read(linux_netplan.RSYSLOG_FILE) is None, settled
    clean(fake)


def test_an_error_in_the_configuration_of_the_service_stops_the_restart(runtime, fake):
    # the default file is valid and decides nothing
    main = fake.path("/etc/rsyslog.conf").read_text()
    site(fake)
    fake.path("/etc/rsyslog.conf").write_text(main)
    fake.hooks.append(("netops-write", lambda: fake.update(rsyslog_invalid=SITE)))
    record = approved(runtime, request("syslog-host", "create", "192.0.2.50", SYSLOG))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_reload_failed"], record
    assert fake.state["restarts"].count("rsyslog") == 1, "only the return restarts the service"
    clean(fake)


def test_an_ordinary_service_keeps_its_check(runtime, fake):
    item = request("syslog-host", "create", "192.0.2.50", SYSLOG)
    first = execute.preview(runtime, DEVICE, item)
    assert first["plan"]["reload"] == ["/usr/sbin/rsyslogd -N1", "systemctl restart rsyslog"]
    # the default file named by the service is the same file: the same command
    fake.update(rsyslog_args=" -f /etc/rsyslog.conf")
    assert execute.preview(runtime, DEVICE, item)["plan_sha256"] == first["plan_sha256"]


def test_syslog_candidate_is_validated_where_a_confined_rsyslogd_may_read_it(runtime, fake):
    # measured live (Ubuntu 26.04, rsyslog 8.2512): the enforced AppArmor profile of rsyslogd refused the candidate in
    # /tmp even for root (error 2104), so every syslog change was refused as invalid
    fake.update(rsyslog_apparmor=True)
    item = request("syslog-host", "create", "192.0.2.50", {"port": 514, "protocol": "udp"})
    record = approved(runtime, item)
    assert record["result"] == "confirmed", record
    assert fake.read(linux_netplan.RSYSLOG_FILE) is not None
    assert list(fake.path("/etc/rsyslog.d").iterdir()) == [fake.path(linux_netplan.RSYSLOG_FILE)], \
        "the validation directory is removed"
    preview = execute.preview_undo(runtime, record["change_id"], "return it", issue=True, endpoint_impact="192.0.2.50")
    undone = execute.undo(runtime, record["change_id"], "return it", preview["plan_sha256"],
                          endpoint_impact="192.0.2.50")
    assert undone["result"] == "confirmed", undone
    assert list(fake.path("/etc/rsyslog.d").iterdir()) == []
    clean(fake)


def test_an_invalid_syslog_candidate_is_still_refused_under_a_confined_rsyslogd(runtime, fake, monkeypatch):
    fake.update(rsyslog_apparmor=True)
    from netops_core.plugins.lx.plan import common

    real_render = common.render

    def invalid(family, model):
        data = real_render(family, model)
        return data.replace(b'protocol="udp"', b'protocol="xdp"') if family == "rsyslog" and data else data

    monkeypatch.setattr(common, "render", invalid)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("syslog-host", "create", "192.0.2.50",
                                                 {"port": 514, "protocol": "udp"}))
    assert refused.value.reason_codes == ["linux_rsyslog_invalid"]
    assert "rsyslog error 2103 2207 2213" in refused.value.reasons[0]
    assert device_writes(fake) == [] and list(fake.path("/etc/rsyslog.d").iterdir()) == []


def test_an_unresolvable_rsyslog_command_line_refuses_the_plan(runtime, fake):
    # the configuration of the service cannot be named: no verification is possible, the plan is refused
    fake.update(rsyslog_args=" $RSYSLOGD_OPTIONS")
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("syslog-host", "create", "192.0.2.50",
                                                 {"port": 514, "protocol": "udp"}))
    assert refused.value.reason_codes == ["linux_read_incomplete"]
    assert device_writes(fake) == []


@pytest.mark.parametrize("command_line", [
    # a wrapper that may pass its own -f to rsyslogd inside
    "{ path=/usr/local/sbin/rsyslog-site ; argv[]=/usr/local/sbin/rsyslog-site -n ; ignore_errors=no ; "
    "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n",
    # rsyslogd started through another program that names it
    "{ path=/usr/bin/env ; argv[]=/usr/bin/env rsyslogd -n ; ignore_errors=no ; start_time=[n/a] ; "
    "stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n",
])
def test_a_service_that_does_not_start_rsyslogd_itself_is_refused(runtime, fake, command_line):
    # framework finding 8: without a visible -f the default file would have been verified, not the one the wrapper
    # loads; the unrecognized start command refuses the plan
    fake.update(rsyslog_exec=command_line)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("syslog-host", "create", "192.0.2.50",
                                                 {"port": 514, "protocol": "udp"}))
    assert refused.value.reason_codes == ["linux_family_unsupported"]
    assert refused.value.reasons == ["the rsyslog service does not start rsyslogd itself; the file it loads cannot be "
                                     "named"]
    assert device_writes(fake) == []


def test_the_main_rsyslog_file_of_the_service_binds_the_plan(runtime, fake):
    # framework finding 13: the service loads /etc/rsyslog-site.conf (-f); its content belongs to the digest of the
    # plan, and an edit after the plan refuses the write with nothing written
    main = "module(load=\"imuxsock\")\n$IncludeConfig /etc/rsyslog.d/*.conf\n"
    fake.path("/etc/rsyslog-site.conf").write_text(main)
    fake.update(rsyslog_args=" -f /etc/rsyslog-site.conf")
    item = request("syslog-host", "create", "192.0.2.50", {"port": 514, "protocol": "udp"})
    first = execute.preview(runtime, DEVICE, item)
    assert first["plan"]["rsyslog_config"] == "/etc/rsyslog-site.conf"
    fake.path("/etc/rsyslog-site.conf").write_text(main + "*.* /var/log/site.log\n")
    second = execute.preview(runtime, DEVICE, item)
    assert second["plan"]["other_files_sha256"] != first["plan"]["other_files_sha256"]
    fake.hooks.append(("netops-write", lambda: fake.path("/etc/rsyslog-site.conf").write_text(main)))
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=second["plan_sha256"])
    assert record["result"] == "rejected" and record["reason_codes"] == ["plan_changed"], record
    assert fake.read(linux_netplan.RSYSLOG_FILE) is None and "rsyslog" not in fake.state["restarts"]
    write = next(command for command in fake.log if "netops-write" in command)
    assert "h /etc etc rsyslog-site.conf" in write
    clean(fake)
    # unchanged, the change is written and verified in the file the service loads
    third = execute.preview(runtime, DEVICE, item)
    assert execute.apply(runtime, DEVICE, request("syslog-host", "create", "192.0.2.50", {
        "port": 514, "protocol": "udp"}, request_id="req-site-again"),
        expected_plan_sha256=third["plan_sha256"])["result"] == "confirmed"


def test_the_service_options_of_fedora_bind_the_plan(runtime, fake):
    item = request("syslog-host", "create", "192.0.2.50", SYSLOG)
    first = execute.preview(runtime, DEVICE, item)["plan"]["other_files_sha256"]
    fake.path("/etc/sysconfig").mkdir()
    assert execute.preview(runtime, DEVICE, item)["plan"]["other_files_sha256"] == first
    fake.path("/etc/sysconfig/rsyslog").write_text('SYSLOGD_OPTIONS=""\n')
    assert execute.preview(runtime, DEVICE, item)["plan"]["other_files_sha256"] != first
