"""The shared steps of the Helper ask the family of a platform; the answer for every platform, and for an unknown one, is
the one that the names in the shared steps gave."""

from dataclasses import replace

import pytest

from conftest import _target
from netops_core.platforms import HELPER_CATALOGS
from netops_helper import engine, engine_page

UNKNOWN = "another_os"
PLATFORMS = sorted({*HELPER_CATALOGS, *HELPER_CATALOGS.values(), "fortiswitch"})
PROFILES = sorted(set(HELPER_CATALOGS.values()))
FORTINET = {"fortinet", "fortiadc", "fortios"}
STANDALONE = ("fabric_engine", "ruckus_zoneflex")


@pytest.fixture(autouse=True)
def no_audit(monkeypatch):
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)


@pytest.mark.parametrize("enrolled", [None, "ssh-rsa AAAA"])
@pytest.mark.parametrize("platform", [*PLATFORMS, UNKNOWN])
def test_the_source_of_the_host_key_line(monkeypatch, platform, enrolled):
    """Only Fortinet, and Switch Engine with an enrolled key, build the line from the pin; every other name is scanned."""
    monkeypatch.setattr(engine, "_HOST_KEY_LINE_CACHE", {})
    monkeypatch.setattr(engine.core_hostkey, "pinned_line", lambda *args: ("pinned", *args[2:]))
    monkeypatch.setattr(engine.core_hostkey, "scan", lambda *args, **kwargs: "scanned")
    monkeypatch.setattr(engine, "_sleep", lambda seconds: None, raising=False)
    auth = replace(_target("linux", "hostname"), host_key=enrolled)
    pinned = platform in FORTINET or platform == "exos" and enrolled
    expected = ("pinned", auth.host_key_fingerprint, enrolled) if pinned else "scanned"
    assert engine.host_key_line(auth, "192.0.2.1", platform) == expected


def test_a_target_without_a_platform_is_scanned(monkeypatch):
    monkeypatch.setattr(engine, "_HOST_KEY_LINE_CACHE", {})
    monkeypatch.setattr(engine.core_hostkey, "pinned_line", lambda *args: pytest.fail("the pin was not verified by a scan"))
    monkeypatch.setattr(engine.core_hostkey, "scan", lambda *args, **kwargs: "scanned")
    target = replace(_target("linux", "hostname"), ssh_platform=None, host_key="ssh-rsa AAAA")
    assert engine.host_key_line(target, "192.0.2.1") == "scanned"


def test_an_unknown_platform_is_refused_before_the_device(monkeypatch):
    monkeypatch.setattr(engine, "read_from_device", lambda *args, **kwargs: pytest.fail("device contacted"))
    with pytest.raises(ValueError):
        engine.ssh_read(_target("linux", "hostname"), UNKNOWN, "hostname", {}, 0, 16_000)


@pytest.mark.parametrize("platform", [*PLATFORMS, UNKNOWN, None])
def test_the_audit_records_the_destination_of_a_fortios_probe_only(platform):
    recorded = {recipe for recipe in ("ping", "traceroute", "sniffer") if engine._probe_recorded(platform, recipe)}
    assert recorded == ({"ping", "traceroute"} if platform == "fortinet" else set())


def _page(monkeypatch, platform, query, rc, text):
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    monkeypatch.setattr(engine, "_verified_read", lambda *args, **kwargs: (rc, text))
    return engine.ssh_read(_target(platform, query), platform, query, {}, 0, 48_000)


@pytest.mark.parametrize("platform", [name for name in PROFILES if name not in STANDALONE])
def test_only_unleashed_names_a_missing_wireless_object(monkeypatch, platform):
    text = "The entry 'x' could not be found. Please check the spelling, and then try again.\n"
    monkeypatch.setattr(engine, "_cli_refused", lambda *args, **kwargs: True)
    query = {"ruckus_unleashed": "system_info", "linux": "hostname"}.get(platform, "version")
    query = query if query in engine.READ_QUERIES[platform] else "system_status"
    answer = _page(monkeypatch, platform, query, 1, text)
    missing = "The device has no access point, WLAN or client with that MAC address or name"
    assert answer["ok"] is False
    assert (answer["error"] == missing) is (platform == "ruckus_unleashed")


@pytest.mark.parametrize("platform", PROFILES)
def test_the_reads_without_the_common_steps(monkeypatch, platform):
    query = next(iter(engine.READ_QUERIES[platform]))
    monkeypatch.setattr(engine, "_fabric_engine_ssh_read", lambda *args: {"ok": True, "read": "fabric_engine"})
    monkeypatch.setattr(engine._ruckus_ssh(), "_zoneflex_ssh_read", lambda *args, **kwargs: {
        "ok": True, "read": "ruckus_zoneflex"})

    def common(*args):
        raise LookupError("the common steps")

    monkeypatch.setattr(engine, "_ssh_read", common)
    if platform in STANDALONE:
        answer = engine.ssh_read(_target(platform, query), platform, query, {}, 0, 48_000)
        assert answer == {"ok": True, "read": platform}
    else:
        with pytest.raises((LookupError, engine.PolicyScopeError)):
            engine.ssh_read(_target(platform, query), platform, query, {}, 0, 48_000)


@pytest.mark.parametrize("platform", PROFILES)
def test_the_platforms_whose_empty_answer_is_an_empty_list(platform):
    assert (platform in engine_page._EMPTY_RECORDS) is (platform in {"cisco_ios", "cisco_xe", "exos"})


@pytest.mark.parametrize("role", ["read-only", "admin"])
@pytest.mark.parametrize("platform", [name for name in PROFILES if name not in STANDALONE])
def test_a_refused_diagnostic_read_names_the_permission_of_fortiadc_only(monkeypatch, platform, role):
    query = "system_status" if platform in FORTINET else next(iter(engine.READ_QUERIES[platform]))
    monkeypatch.setattr(engine, "read_from_device", lambda *args, **kwargs: (1, "refused\n"))
    monkeypatch.setattr(engine, "_cli_refused", lambda *args, **kwargs: True)
    monkeypatch.setattr(engine, "_fortiadc_diagnose_refused", lambda command, output: True)
    answer = engine._triage_read(replace(_target(platform, query), account_role=role), platform, query)
    assert answer["ok"] is False
    assert (answer.get("detail") == "diagnose_not_permitted") is (platform == "fortiadc")


@pytest.mark.parametrize("role,code", [("read-only", "permission_denied"), ("admin", None)])
def test_a_refused_interface_listing_of_fortiadc(monkeypatch, role, code):
    catalogue = engine.plugin_host.read_catalogue()
    monkeypatch.setattr(engine.plugin_host, "read_catalogue", lambda: _With(catalogue))
    monkeypatch.setattr(engine, "read_from_device", lambda *args, **kwargs: (1, "refused\n"))
    monkeypatch.setattr(engine, "_cli_refused", lambda *args, **kwargs: True)
    target = replace(_target("fortiadc", "interface_list"), account_role=role)
    answer = engine._triage_read(target, "fortiadc", "interface_list")
    assert (answer["ok"], answer.get("error_code"), answer["reason"]) == (False, code, code or "device_cli_error")
    assert "detail" not in answer


class _With:
    """The read catalogue whose listing refusal is always the one of a read-only profile."""

    def __init__(self, catalogue):
        self._catalogue = catalogue

    def __getattr__(self, name):
        return getattr(self._catalogue, name)

    def adc_interface_exec_refusal(self, command, output):
        return "refused"
