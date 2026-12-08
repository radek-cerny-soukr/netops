"""Log queries keep all device records across byte pages."""
import pytest

import netops_helper.engine as engine
from conftest import _target

STAMP = "11/08/2026 22:{minute:02d}:{second:02d}.00 <Info:vlan.msgs.portLinkStateDown> Port {number} link down"


def _log(count, extra=0):
    lines = []
    for number in range(count):
        lines.append(STAMP.format(minute=number // 60 % 60, second=number % 60, number=number))
        lines.extend(f"    continuation {number}.{part}" for part in range(extra))
    return "\n".join(lines) + "\n"


def _read(monkeypatch, query, body, offset=0, max_bytes=48000, content_sha256=None):
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    monkeypatch.setattr(engine, "_verified_read", lambda *a, **kw: (0, body))
    return engine.ssh_read(_target("extreme_exos", query), "extreme_exos", query, {}, offset, max_bytes, content_sha256)


@pytest.mark.parametrize("query", ["log_messages", "log_warnings", "log_configuration"])
def test_long_exos_output_keeps_all_records_and_continuations(monkeypatch, query):
    body = _log(250, extra=2)
    answer = _read(monkeypatch, query, body)
    assert answer["complete"] and answer["untrusted_device_output"] == body


@pytest.mark.parametrize("profile", ["extreme_exos", "cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos",
                                     "juniper_junos", "juniper_junos_els"])
def test_long_log_can_be_reassembled_from_the_same_snapshot(monkeypatch, profile):
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    stamp = "2026 Nov  8 22:00:00" if profile == "cisco_nxos" else "Nov  8 22:00:00"
    body = _log(600, extra=2) if profile == "extreme_exos" else "".join(
        f"{stamp} host %SYS-6-TEST: message {number}\n" for number in range(250))
    monkeypatch.setattr(engine, "_verified_read", lambda *a, **kw: (0, body))
    auth = _target(profile, "log_messages")
    answer = first = engine.ssh_read(auth, profile, "log_messages", {}, 0, 2000, None)
    pages = [first["untrusted_device_output"]]
    assert first["next_offset"] is not None
    monkeypatch.setattr(engine, "_verified_read", lambda *a, **kw: pytest.fail("pagination re-read the device"))
    while answer["next_offset"] is not None:
        answer = engine.ssh_read(auth, profile, "log_messages", {}, answer["next_offset"], 2000, first["content_sha256"])
        assert answer["pagination_source"] == "cached"
        pages.append(answer["untrusted_device_output"])
    assert answer["complete"] and "".join(pages) == body


@pytest.mark.parametrize("profile", ["juniper_junos", "juniper_junos_els"])
@pytest.mark.parametrize("query", ["log_messages", "log_interactive_commands"])
def test_junos_last_pager_mark_is_removed_and_does_not_make_the_log_truncated(monkeypatch, profile, query):
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    lines = [f"Nov  9 01:00:{number % 60:02d}  host mgd[1]: UI_TEST: message {number}\n" for number in range(120)]
    body = "".join(lines[:-1]) + "---(more 100%)---" + " " * 40 + lines[-1]       # as printed by `| last 200 | no-more`
    monkeypatch.setattr(engine, "_verified_read", lambda *a, **kw: (0, body))
    answer = engine.ssh_read(_target(profile, query), profile, query, {}, 0, 48_000, None)
    text = answer["untrusted_device_output"]
    assert "(more" not in text and "message 119\n" in text and answer["normalized"]["status"] != "truncated"


@pytest.mark.parametrize('profile', ['juniper_junos', 'juniper_junos_els'])
@pytest.mark.parametrize('query', ['log_messages', 'log_interactive_commands'])
def test_real_junos_pager_artifact_preserves_all_200_messages(monkeypatch, profile, query):
    from pathlib import Path
    path = Path(__file__).parent / 'fixtures/real/juniper_junos_els/vjunosswitch_26.2R1.7' / (query + '.admin.txt')
    body = path.read_text()
    expected = [line for line in body.splitlines() if line.strip() and '---(more 100%)---' not in line]
    assert len(expected) == 200
    monkeypatch.setattr(engine, 'record', lambda *a, **kw: None)
    monkeypatch.setattr(engine, '_verified_read', lambda *a, **kw: (0, body))
    answer = engine.ssh_read(_target(profile, query), profile, query, {}, 0, 48_000, None)
    assert answer['untrusted_device_output'].splitlines() == expected
    assert answer['ok']
    assert answer['normalized']['status'] == 'unparsed'  # Raw log queries have no structured adapter.
