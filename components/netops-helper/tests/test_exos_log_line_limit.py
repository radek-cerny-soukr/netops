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


def _walk_pages(monkeypatch, query, body, max_bytes):
    answer = first = _read(monkeypatch, query, body, max_bytes=max_bytes)
    pages = [answer]
    while answer["next_offset"] is not None:
        answer = _read(monkeypatch, query, body, answer["next_offset"], max_bytes, first["content_sha256"])
        pages.append(answer)
    return pages


@pytest.mark.parametrize("text", ["x", "ž"])
def test_a_line_longer_than_a_page_is_cut_with_a_marked_continuation_and_nothing_is_lost(monkeypatch, text):
    # One log line of 2500 bytes (UTF-8: the cut is moved to a character boundary) between two short lines.
    # Plain text is paged by bytes: a cut inside a line is marked by complete=false and next_offset, the next page
    # starts exactly there, and all pages together are the original text. Only JSON-record texts are refused instead.
    long_line = STAMP.format(minute=0, second=1, number=1) + " " + text * (1250 if text == "ž" else 2400) + "\n"
    body = _log(1) + long_line + _log(1)
    pages = _walk_pages(monkeypatch, "log_messages", body, 1_000)
    assert len(pages) >= 3 and "".join(page["untrusted_device_output"] for page in pages) == body
    offset = 0
    for page in pages[:-1]:
        assert page["complete"] is False and page["next_offset"] == page["offset"] + page["returned_bytes"] > offset
        assert page["returned_bytes"] == len(page["untrusted_device_output"].encode()) <= 1_000
        offset = page["next_offset"]
    last = pages[-1]
    assert last["complete"] is True and last["next_offset"] is None
    assert {page["content_sha256"] for page in pages} == {pages[0]["content_sha256"]}
    # An offset inside a multibyte character is refused, so a client cannot read a damaged character.
    inside = body.encode().index("ž".encode()) + 1 if text == "ž" else None
    if inside is not None:
        first = _read(monkeypatch, "log_messages", body, max_bytes=1_000)  # the snapshot of a new read
        with pytest.raises(ValueError, match="UTF-8 boundary"):
            _read(monkeypatch, "log_messages", body, inside, 1_000, first["content_sha256"])


def test_the_strict_and_schema_views_use_the_same_page_function_and_mark_the_cut_the_same_way():
    # read_visibility and tool_visibility page their text with engine._page_text(whole_lines=True), as the engine does.
    text = "short\n" + "y" * 2500 + "\nlast\n"
    pages, offset = [], 0
    while True:
        page = engine._page_text(text, offset, 1_000, whole_lines=True)
        pages.append(page)
        if page["next_offset"] is None:
            break
        assert page["complete"] is False and page["next_offset"] > offset
        offset = page["next_offset"]
    assert "".join(page["untrusted_device_output"] for page in pages) == text and pages[-1]["complete"] is True
