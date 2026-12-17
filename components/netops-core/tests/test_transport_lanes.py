from types import SimpleNamespace

import pytest

from netops_core import legacy_ssh, transport_lanes as lanes
from netops_core.plugins.ft.read import connection_spacing


SPACING = {"fortinet": 5.0, "fortiadc": 5.0}
TRANSPORTS = {"linux": "exec", "fortinet": "exec", "fortiadc": "exec", "fabric_engine": "pty"}


def test_module_holds_no_second_copy_of_other_data():
    for name in ("SSH_LEGACY_PROFILES", "SSH_LEGACY_KEX", "LEGACY_HOST_KEY_ALGS", "LEGACY_KEX_ALGS",
                 "OPENSSH_LEGACY_OPTIONS", "check_legacy_mapping", "SSH_TRANSPORTS", "PLATFORM_PREAMBLE",
                 "CONNECTION_SPACING_SECONDS", "JUNOS_TRACEROUTE_TIMEOUT_SECONDS", "RUCKUS_LOGIN_PROMPT",
                 "RUCKUS_ENABLE_COMMAND"):
        assert not hasattr(lanes, name), name


def test_fortinet_spacing_lives_in_the_plugin():
    assert connection_spacing.CONNECTION_SPACING_SECONDS == SPACING


def test_transport_mapping_check_takes_the_tables_from_the_role():
    lanes.check_transport_mapping(set(TRANSPORTS), TRANSPORTS, {"linux": ("x",)}, SPACING)
    for platforms, transports, preamble, spacing in (
        (set(TRANSPORTS) - {"linux"}, TRANSPORTS, {}, SPACING),
        (set(TRANSPORTS), {**TRANSPORTS, "linux": "serial"}, {}, SPACING),
        (set(TRANSPORTS), TRANSPORTS, {"fabric_engine": ("x",)}, SPACING),
        (set(TRANSPORTS), TRANSPORTS, {}, {"cisco_ios": 1.0}),
        (set(TRANSPORTS), TRANSPORTS, {}, {"fortinet": -1.0}),
        (set(TRANSPORTS), TRANSPORTS, {}, {"fortinet": True}),
    ):
        with pytest.raises(RuntimeError, match="transport mapping"):
            lanes.check_transport_mapping(platforms, transports, preamble, spacing)


def test_legacy_message_names_the_refused_algorithm_and_both_profiles():
    text = lanes.legacy_ssh_required_message("sw1", None)
    assert text.startswith('target "sw1" offers no SSH host key')
    assert "ssh-rsa" in text and "rsa-sha1-dh14" in text
    assert lanes.refused_host_key_algorithms("rsa-sha1") == []
    assert lanes.refused_host_key_algorithms("rsa-sha1-dh14") == []
    assert lanes.refused_host_key_algorithms(None) == ["ssh-rsa"]


def test_refused_algorithms_follow_the_single_legacy_ssh_table(monkeypatch):
    options = {**legacy_ssh.OPENSSH_OPTIONS, "rsa-sha1": ("HostKeyAlgorithms=+ssh-dss",)}
    monkeypatch.setattr(legacy_ssh, "OPENSSH_OPTIONS", options)
    assert lanes.refused_host_key_algorithms("rsa-sha1") == ["ssh-rsa"]
    assert lanes.refused_host_key_algorithms(None) == ["ssh-dss", "ssh-rsa"]


def test_module_is_pure_it_starts_no_process_and_holds_no_lock_file_or_cache():
    import ast
    import inspect
    tree = ast.parse(inspect.getsource(lanes))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {(node.module or "").split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert not imported & {"subprocess", "threading", "fcntl", "tempfile", "socket", "os", "sys", "time", "stat",
                           "contextlib", "pathlib"}, imported
    assert [node.name for node in tree.body if isinstance(node, ast.ClassDef)] == ["DeviceCredential"]
    for name in ("ConnectionLanes", "HostKeyLineCache", "subprocess_getaddrinfo"):
        assert not hasattr(lanes, name), name


def test_wait_step_is_bounded_by_the_deadline_and_the_call_budget():
    assert lanes.wait_step(10.0, 1, 5.0) == 1
    assert lanes.wait_step(10.0, 8, 5.0) == 5.0
    assert lanes.wait_step(10.0, 8, 5.0, read_timeout=lambda seconds: seconds / 2) == 2.5
    for now in (10.0, 11.0):
        with pytest.raises(TimeoutError, match="lane is busy"):
            lanes.wait_step(10.0, 1, now)


def test_stored_start_keeps_a_valid_time_and_refuses_a_damaged_one():
    assert lanes.stored_start(b"") is None
    assert lanes.stored_start(lanes.encoded_start(123.5)) == 123.5
    assert lanes.encoded_start(0.0) == b"\0" * 8
    for damaged in (b"123", b"\0" * 9, lanes.encoded_start(float("nan")), lanes.encoded_start(float("inf")),
                    lanes.encoded_start(-1.0)):
        with pytest.raises(ValueError, match="timestamp is invalid"):
            lanes.stored_start(damaged)


def test_spacing_waits_for_the_previous_start_of_the_platform():
    assert lanes.spacing_wait(None, 5.0, 100.0) == 0.0
    assert lanes.spacing_wait(100.0, 5.0, 102.0) == pytest.approx(3.0)
    assert lanes.spacing_wait(100.0, 5.0, 105.0) == 0.0
    assert lanes.spacing_wait(100.0, 5.0, 200.0) == 0.0
    assert lanes.spacing_wait(100.0, 0.0, 100.5) == 0.0   # a platform without spacing never waits
    lanes.check_spacing_fits(3.0, 3.0)
    with pytest.raises(TimeoutError, match="spacing exceeds the remaining read time"):
        lanes.check_spacing_fits(3.0, 2.0)


def test_lane_names_and_safety_checks():
    assert lanes.lane_directory_name("lane-test", 1000) == "lane-test-1000"
    name = lanes.lane_file_name("192.0.2.1", 22)
    assert name.endswith(".lane") and len(name) == 69 and name != lanes.lane_file_name("192.0.2.1", 2222)
    lanes.check_lane_directory(1000, 0o700, 1000)
    lanes.check_lane_file(True, 1, 1000, 0o600, 1000)
    for owner, mode in ((0, 0o700), (1000, 0o755), (1000, 0o770)):
        with pytest.raises(ValueError, match="directory is unsafe"):
            lanes.check_lane_directory(owner, mode, 1000)
    for regular, links, owner, mode in ((False, 1, 1000, 0o600), (True, 2, 1000, 0o600), (True, 1, 0, 0o600),
                                        (True, 1, 1000, 0o644)):
        with pytest.raises(ValueError, match="file is unsafe"):
            lanes.check_lane_file(regular, links, owner, mode, 1000)


def test_host_key_cache_decisions_expire_and_evict_the_oldest():
    assert lanes.host_key_expiry(100.0) == 100.0 + lanes.HOST_KEY_CACHE_TTL_SECONDS
    assert lanes.host_key_expiry(100.0, 10) == 110.0
    assert not lanes.host_key_entry_expired(110.0, 109.9)
    assert lanes.host_key_entry_expired(110.0, 110.0) and lanes.host_key_entry_expired(110.0, 200.0)
    entries = {("a", 22, "p"): (10.0, "A"), ("b", 22, "p"): (11.0, "B")}
    assert lanes.host_key_eviction(entries, ("c", 22, "p"), 2) == ("a", 22, "p")
    assert lanes.host_key_eviction(entries, ("b", 22, "p"), 2) is None   # a stored key is replaced, none gives way
    assert lanes.host_key_eviction(entries, ("c", 22, "p"), 3) is None
    assert lanes.host_key_eviction({}, ("c", 22, "p")) is None


def test_resolution_refuses_ipv6_outside_scope_and_empty_answers():
    class Refused(Exception):
        pass
    rows = lambda host: [(0, 0, 0, "", ("192.0.2.9", 0)), (0, 0, 0, "", ("192.0.2.8", 0))]
    call = lambda host, **kw: lanes.resolve_target_ipv4(
        host, refuse=Refused, allows_address=kw.get("allows", lambda a: True),
        require_dns=kw.get("dns", lambda: None), lookup=kw.get("lookup", rows))
    assert call("192.0.2.1") == ("192.0.2.1",)
    assert call("name.invalid") == ("192.0.2.8", "192.0.2.9")
    with pytest.raises(Refused, match="only IPv4"):
        call("2001:db8::1")
    with pytest.raises(Refused, match="did not resolve"):
        call("name.invalid", lookup=lambda host: [])
    with pytest.raises(Refused, match="outside the egress"):
        call("name.invalid", allows=lambda a: a != "192.0.2.8")
    def deny():
        raise Refused("dns")
    with pytest.raises(Refused, match="dns"):
        call("name.invalid", dns=deny)


def test_credential_handle_hides_the_secret():
    handle = lanes.DeviceCredential(SimpleNamespace(credential_kind="password", login="u", secret="s3cret-value"))
    assert handle.use() == "s3cret-value" and "s3cret" not in repr(handle) + str(handle)
