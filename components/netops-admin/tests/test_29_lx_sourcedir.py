"""Chrony source directories in the Linux preview, guarded change and independent readback."""

import re

import pytest

import fake_linux
import fake_linux_ntp
from netops_admin import execute
from netops_admin.errors import Rejected
from test_linux_admin import (DEVICE, approved, clean, device_writes, enrolled, fake, lx_ntp, lx_transaction,
                              request, runtime)

SERVER = "time.example"
OWN = "/etc/chrony/conf.d/90-netops.conf"
SITE = "/etc/chrony/sources.d/site.sources"
STANDARD = "/etc/chrony/sources.d"
DHCP = "/run/chrony-dhcp"


@pytest.fixture
def chrony(runtime, fake, monkeypatch):
    fake_linux_ntp.run_chrony(fake, pool=None)
    # Map the DHCP directory into the simulated host too, including for the shell's file name checks.
    monkeypatch.setattr(fake_linux, "DEVICE_PATH", re.compile(
        fake_linux.DEVICE_PATH.pattern.replace("run/netplan", "run/chrony-dhcp|run/netplan")))
    main = fake_linux_ntp.chrony_config(fake.root)

    def configure(*lines):
        config = [f"confdir {fake.root}/etc/chrony/conf.d"]
        for line in lines:
            paths = " ".join(f"{fake.root}{path}" for path in line.split())
            config.append(f"sourcedir {paths}")
        main.write_text("\n".join(config) + "\n")

    return configure


def create():
    return request("ntp-server", "create", SERVER)


def refused(runtime, fake, code):
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, create())
    assert caught.value.reason_codes == [code]
    assert not device_writes(fake) and fake.read(OWN) is None


@pytest.mark.parametrize("suffix", ["", "/"])
def test_duplicate_prevents_confirmation(runtime, fake, chrony, suffix):
    chrony(DHCP, STANDARD + suffix)
    assert approved(runtime, create())["result"] == "confirmed"
    before = fake.read(OWN)
    site = fake.path(SITE)
    site.write_text("peer TIME.example\n")
    deleted = approved(runtime, request("ntp-server", "delete", SERVER, endpoint_impact=SERVER))
    assert deleted["result"] == "reverted"
    assert deleted["reason_codes"] == ["linux_verification_failed"]
    assert fake.read(OWN) == before and site.read_text() == "peer TIME.example\n"
    clean(fake)


@pytest.mark.parametrize("directories", [(STANDARD + "/",), (DHCP + "/ " + STANDARD + "/",),
                                         (STANDARD + " " + DHCP,), (DHCP, STANDARD)])
def test_duplicate_in_any_argument_refuses_create(runtime, fake, chrony, directories):
    chrony(*directories)
    fake.path(SITE).write_text("pool TIME.example iburst\n")
    refused(runtime, fake, "linux_object_exists")
    assert fake.read(SITE) == b"pool TIME.example iburst\n"


@pytest.mark.parametrize("directories", [(STANDARD + " /etc/extra",), ("/etc/extra " + STANDARD,),
                                         (DHCP, STANDARD, "/etc/extra/")])
def test_untracked_directory_even_with_matching_filenames(runtime, fake, chrony, directories):
    chrony(*directories)
    extra = fake.path("/etc/extra/site.sources")
    extra.parent.mkdir()
    extra.write_text("server other.example\n")
    fake.path(SITE).write_text("server site.example\n")
    refused(runtime, fake, "linux_read_incomplete")
    assert extra.read_text() == "server other.example\n" and fake.read(SITE) == b"server site.example\n"
    assert not any("/etc/extra" in command for command in fake.log + fake.check_log)


@pytest.mark.parametrize("directories", [STANDARD + " " + DHCP, DHCP + " " + STANDARD + "/"])
def test_same_filename_in_one_directive_is_ambiguous(runtime, fake, chrony, directories):
    chrony(directories)
    dynamic = fake.path(DHCP + "/site.sources")
    dynamic.parent.mkdir(parents=True)
    dynamic.write_text("server dynamic.example\n")
    fake.path(SITE).write_text("server site.example\n")
    refused(runtime, fake, "linux_read_incomplete")
    assert dynamic.read_text() == "server dynamic.example\n" and fake.read(SITE) == b"server site.example\n"


def test_distinct_sources_ignore_dhcp(runtime, fake, chrony):
    chrony(STANDARD + "/ " + DHCP + "/")
    dynamic = fake.path(DHCP + "/lease.sources")
    dynamic.parent.mkdir(parents=True)
    dynamic.write_text("server time.example\n")
    fake.path(SITE).write_text("pool site.example\n")
    assert approved(runtime, create())["result"] == "confirmed"
    assert approved(runtime, request("ntp-server", "delete", SERVER))["result"] == "confirmed"
    assert fake.read(OWN) is None and fake.read(SITE) == b"pool site.example\n"
    assert dynamic.read_text() == "server time.example\n"
    clean(fake)


def test_different_accounts_cannot_authorize_a_change(runtime, fake, chrony):
    chrony(STANDARD + "/")

    def after_writer():
        fake.hooks.append((r"^/usr/sbin/chronyd -p$", lambda: fake.path(SITE).write_text("peer other.example\n")))
    fake.hooks.append((r"^/usr/sbin/chronyd -p$", after_writer))
    refused(runtime, fake, "linux_read_incomplete")
    assert not fake.hooks
    assert all(any("netops-chrony-sources" in cmd for cmd in log) for log in (fake.log, fake.check_log))


def test_new_source_between_preview_and_apply(runtime, fake, chrony):
    chrony(STANDARD + "/")
    item = create()
    plan = execute.preview(runtime, DEVICE, item)
    fake.path(SITE).write_text("server time.example\n")
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, DEVICE, item, expected_plan_sha256=plan["plan_sha256"])
    assert caught.value.reason_codes == ["linux_object_exists"]
    assert not device_writes(fake) and fake.read(OWN) is None
    assert fake.read(SITE) == b"server time.example\n"


def test_readback_refuses_an_untracked_second_directory(runtime, fake, chrony):
    chrony(STANDARD + " /etc/extra")
    checker = lx_transaction.Session(runtime.access_factory(runtime.config.devices[DEVICE]), check=True)
    with pytest.raises(Rejected) as caught:
        lx_ntp.check_reads(checker, {"service": "chrony", "unit": "chrony.service"})
    assert caught.value.reason_codes == ["linux_read_incomplete"]
    assert not device_writes(fake)
