"""DNS identity, spelling and label lengths in Linux NTP plans and verification."""

from dataclasses import replace

import pytest

import fake_linux_ntp
from netops_admin import execute, plugin_host
from netops_admin.errors import Rejected
from test_linux_admin import (DEVICE, approved, clean, device_writes, enrolled, fake, make_runtime, request,
                              runtime, undo_change)

ntp = plugin_host.lx_layer("plan.ntp")
NAME = "Time.Example"
OTHER = "Other.example"


@pytest.fixture(params=["timesyncd", "chrony"])
def service(runtime, fake, request):
    if request.param == "chrony":
        fake_linux_ntp.run_chrony(fake, pool=None)
        return ntp.CHRONY_DEBIAN.path
    return ntp.TIMESYNCD_FILE


def add_site_file(fake, service, name):
    if service == ntp.TIMESYNCD_FILE:
        path = fake.path("/etc/systemd/timesyncd.conf.d/site.conf")
        path.parent.mkdir(exist_ok=True)
        path.write_text(f"[Time]\nNTP={name}\n")
        fake.update(ntp=fake_linux_ntp.timesyncd_servers(fake.root))
    else:
        path = fake.path("/etc/chrony/conf.d/site.conf")
        path.write_text(f"server {name} iburst\n")
        fake.update(chrony_loaded=fake_linux_ntp.loaded(fake.root))
    return path


def refused(runtime, item, code):
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, item)
    assert caught.value.reason_codes == [code]


def test_inventory_protects_all_spellings(tmp_path, runtime, fake, service):
    protected = make_runtime(tmp_path, fake, protected={"ntp-server": [NAME]})
    for op in ("create", "delete"):
        refused(protected, request("ntp-server", op, NAME.lower()), "linux_protected")
    assert device_writes(fake) == []


def test_foreign_source_is_known_but_never_owned(runtime, fake, service):
    site = add_site_file(fake, service, NAME)
    before = site.read_bytes()
    refused(runtime, request("ntp-server", "create", NAME.lower()), "linux_object_exists")
    refused(runtime, request("ntp-server", "delete", NAME.lower()), "linux_not_owned")
    assert device_writes(fake) == [] and site.read_bytes() == before and fake.read(service) is None


def test_distinct_names_can_coexist(runtime, fake, service):
    site = add_site_file(fake, service, OTHER)
    before = site.read_bytes()
    created = approved(runtime, request("ntp-server", "create", NAME))
    assert created["result"] == "confirmed" and NAME.encode() in fake.read(service)
    refused(runtime, request("ntp-server", "create", NAME.upper()), "linux_object_exists")
    assert approved(runtime, request("ntp-server", "delete", NAME))["result"] == "confirmed"
    assert fake.read(service) is None and site.read_bytes() == before


def test_delete_by_another_spelling_and_undo(runtime, fake, service):
    assert approved(runtime, request("ntp-server", "create", NAME))["result"] == "confirmed"
    before = fake.read(service)
    key = NAME.lower()
    refused(runtime, request("ntp-server", "delete", key), "endpoint_impact_required")
    deleted = approved(runtime, request("ntp-server", "delete", key, endpoint_impact=key))
    assert deleted["result"] == "confirmed" and fake.read(service) is None
    assert deleted["linux_inverse"]["key"] == NAME
    assert undo_change(runtime, deleted, NAME)["result"] == "confirmed"
    assert fake.read(service) == before
    clean(fake)


def test_remaining_case_variant_prevents_confirmation(runtime, fake, service):
    assert approved(runtime, request("ntp-server", "create", NAME))["result"] == "confirmed"
    before = fake.read(service)
    site = add_site_file(fake, service, NAME.lower())
    original = site.read_bytes()
    deleted = approved(runtime, request("ntp-server", "delete", NAME, endpoint_impact=NAME))
    assert deleted["result"] == "reverted" and deleted["reason_codes"] == ["linux_verification_failed"]
    assert fake.read(service) == before and site.read_bytes() == original
    clean(fake)


def test_legacy_duplicates_make_delete_ambiguous(runtime, fake, service):
    names = [NAME, NAME.upper()]
    before = ntp.render(names) if service == ntp.TIMESYNCD_FILE else ntp.render_chrony(names)
    path = fake.path(service)
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(before)
    fake.update(ntp=names, chrony_loaded=names)
    refused(runtime, request("ntp-server", "delete", NAME, endpoint_impact=NAME), "linux_request_invalid")
    assert device_writes(fake) == [] and fake.read(service) == before


def test_readback_and_impact_use_dns_identity(service):
    layout = None if service == ntp.TIMESYNCD_FILE else ntp.CHRONY_DEBIAN
    created = ntp.change(None, request("ntp-server", "create", NAME), None, (), layout)
    reads = {"ntp_servers": (NAME.lower(),)}
    assert ntp.observed(created.expect, reads)
    assert not ntp.observed(created.restore, reads)
    with pytest.raises(Rejected) as caught:
        ntp.change(None, request("ntp-server", "delete", NAME), created.after, reads["ntp_servers"], layout)
    assert caught.value.reason_codes == ["endpoint_impact_required"]


@pytest.mark.parametrize(("name", "valid"), [
    *((prefix + "A" * size + ".example", size <= 63) for prefix in ("", "a.") for size in range(62, 66)),
    ("a", True), ("a-b.example", True), ("a..example", False), ("a.-b.example", False),
    ("a.b-.example", False), ("a.example.", False), ("192.0.2.123", True), ("192.0.2.999", False),
])
def test_name_in_preview(runtime, fake, service, name, valid):
    item = request("ntp-server", "create", name)
    if valid:
        plan = execute.preview(runtime, DEVICE, item)["plan"]
        line = f"NTP={name}" if service == ntp.TIMESYNCD_FILE else f"server {name} iburst"
        assert plan["drop_in"]["after"][-1] == line
    else:
        refused(runtime, item, "linux_request_invalid")
    assert device_writes(fake) == [] and fake.read(service) is None


def test_full_name_length_in_linux_planner(runtime, fake, service):
    # The shared request parser limits keys to 128 characters. Exercise the Linux DNS limit independently.
    name = ("A" * 63 + ".") * 3 + "b" * 53 + ".example"
    assert len(name) == 253
    too_long = name.replace(".example", "b.example")
    item = replace(request("ntp-server", "create", NAME), key=name)
    assert execute.preview(runtime, DEVICE, item)["plan"]["expect"]["server"] == name
    refused(runtime, replace(item, key=too_long), "linux_request_invalid")
    with pytest.raises(Rejected) as caught:
        ntp.parse_key("ntp-server", too_long)
    assert caught.value.reason_codes == ["linux_request_invalid"]
    assert device_writes(fake) == [] and fake.read(service) is None


@pytest.mark.parametrize("size", [63, 64])
def test_legacy_label_delete_and_restore(runtime, fake, service, size):
    name = "Time." + "A" * size + ".example"
    before = ntp.render([name]) if service == ntp.TIMESYNCD_FILE else ntp.render_chrony([name])
    path = fake.path(service)
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(before)
    fake.update(ntp=[name], chrony_loaded=[name])
    key = name.lower()
    refused(runtime, request("ntp-server", "delete", key), "endpoint_impact_required")
    deleted = approved(runtime, request("ntp-server", "delete", key, endpoint_impact=key))
    assert deleted["result"] == "confirmed" and fake.read(service) is None
    if size == 64:
        refused(runtime, request("ntp-server", "create", name), "linux_request_invalid")
    assert undo_change(runtime, deleted, name)["result"] == "confirmed"
    assert fake.read(service) == before
    clean(fake)


def test_legacy_delete_still_requires_a_safe_owned_name(runtime, fake, service):
    refused(runtime, request("ntp-server", "delete", "a" * 64 + ".example"), "linux_not_owned")
    for name in ("a" * 65 + ".example", "a.-b.example", "a..example", "192.0.2.999"):
        refused(runtime, request("ntp-server", "delete", name), "linux_request_invalid")
    assert device_writes(fake) == [] and fake.read(service) is None
