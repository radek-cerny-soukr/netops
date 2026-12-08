"""Contract K1 (1.0.18): `unparsed_lines_text` reaches the client like the log text itself.

The log parsers list device lines that are not in the returned text in the coverage field `unparsed_lines_text`
(`log_history` of EXOS, IOS/IOS XE and NX-OS, `log_summary` of the EOS log windows), after `redact_device_log`.
1. The Proxy and the worker give the field the treatment of the device text: only known secrets are masked again,
   the generic JSON redaction does not rewrite a line (`password=<REDACTED>` stays as the Helper wrote it).
2. A paged read rechecks the field against the secrets learned between pages, like the text: a learned secret in
   the field expires the snapshot.
3. The audit's continuation check uses the device log rule of the read for log queries.

Reads use the MCP server, the production Proxy, the worker and `engine.ssh_read` with a fake SSH transport that
answers from real captures (IOL XE 17.18.2, Nexus 9300v 9.3.12, cEOS 4.36.1F, X435 33.7.1.6). All secret values
are synthetic.
"""

import dataclasses
import json

import pytest

from conftest import _target
from netops import worker
from netops_helper import engine
from netops_helper.log_cisco import EosUnreadableLines
from test_log_cisco_unparsed import (  # noqa: F401
    LOGGED, MASK, NXOS, NXOS_LOG, NXOS_PREFIX, XE, _empty_page_cache, device, eos_read, nxos_read, xe_read,
)
from test_switch_health_exos_health import LOG, X435, captured, log_read, public  # noqa: F401

VAULT_SECRET = "fixture-password"  # the vault credential of the `device` fixture: a known secret of the session


# --- 1. Helper -> Proxy -> worker: the field arrives as the Helper wrote it ------------------------------------

def test_xe_unparsed_lines_reach_the_client_as_the_helper_masked_them(device):
    baseline = xe_read(device, "")["log_history"]["unparsed_lines_text"]
    unreadable = LOGGED.replace("Nov 19", "Nov 39") + "username ops password 0 synthetic-K1-xe-a"
    body = (f"{unreadable}\n  its continuation password=synthetic-K1-xe-b\n"
            f"  retry with {VAULT_SECRET}\n")
    result = xe_read(device, body)
    assert result["log_history"]["unparsed_lines_text"] == [
        *baseline,
        unreadable.replace("synthetic-K1-xe-a", MASK),
        f"  its continuation password={MASK}",
        f"  retry with {MASK}",
    ]
    assert "synthetic-K1" not in json.dumps(result) and VAULT_SECRET not in json.dumps(result)


def test_nxos_unparsed_lines_equal_the_same_lines_of_the_unfiltered_text(device):
    orphans = ["  orphan diagnostic password=synthetic-K1-nx-a", f"  orphan diagnostic {VAULT_SECRET}"]
    extra = "".join(line + "\n" for line in orphans)
    extra += f"{NXOS_PREFIX}%ETHPORT-3-IF_DOWN_LINK_FAILURE: Interface Ethernet1/3 is down\n"
    unfiltered = nxos_read(device, extra, {})
    text = unfiltered["untrusted_device_output"].splitlines()
    expected = [f"  orphan diagnostic password={MASK}", f"  orphan diagnostic {MASK}"]
    assert all(line in text for line in expected)

    filtered = nxos_read(device, extra, {"severity": "errors", "interface": "Ethernet1/3"})
    assert filtered["log_history"]["unparsed_lines_text"] == expected
    both = json.dumps(filtered) + json.dumps(unfiltered)
    assert "synthetic-K1" not in both and VAULT_SECRET not in both


def test_eos_unparsed_lines_equal_the_same_lines_of_the_unfiltered_text(device):
    from test_log_cisco_unparsed import EOS

    lines = ["unrecognized log line naming Ethernet12 password=synthetic-K1-eos-a",
             f"unrecognized log line naming Ethernet12 retry by {VAULT_SECRET}"]
    text = EOS["log_messages_range_ro"]["text"] + "".join(line + "\n" for line in lines)
    expected = [f"unrecognized log line naming Ethernet12 password={MASK}",
                f"unrecognized log line naming Ethernet12 retry by {MASK}"]
    unfiltered = eos_read(device, text)
    assert unfiltered["untrusted_device_output"].splitlines()[-2:] == expected
    filtered = eos_read(device, text, "Ethernet12")
    assert filtered["log_summary"]["unparsed_lines_text"] == expected
    both = json.dumps(filtered) + json.dumps(unfiltered)
    assert "synthetic-K1" not in both and VAULT_SECRET not in both


def test_exos_unparsed_line_with_an_assignment_keeps_its_label(public):
    malformed = "Unparsed device log: login retry password=synthetic-K1-exos from 192.0.2.4\n"
    real_capture = captured("log-port")
    public[1][LOG.format("memory-buffer", "info")] = malformed + real_capture.replace("total of 4", "total of 5")
    result = log_read(public, params={"interface": "11"})
    assert result["log_history"]["unparsed_lines_text"] == [malformed.replace("synthetic-K1-exos", MASK)]
    assert "synthetic-K1" not in json.dumps(result)


LOG_FIELDS = [
    pytest.param("cisco_xe", "log_history", "log_history", id="xe"),
    pytest.param("cisco_ios", "log_history", "log_history", id="ios"),
    pytest.param("cisco_nxos", "log_history", "log_history", id="nxos"),
    pytest.param("extreme_exos", "log_history", "log_history", id="exos"),
    pytest.param("arista_eos", "log_messages_range", "log_summary", id="eos-range"),
    pytest.param("arista_eos", "log_messages_last", "log_summary", id="eos-last"),
]


@pytest.mark.parametrize("platform,query,coverage", LOG_FIELDS)
def test_worker_keeps_only_the_log_coverage_field_out_of_the_generic_redaction(platform, query, coverage):
    known = "synthetic-K1-known"
    ordinary = "password: synthetic-K1-ordinary"
    payload = {
        "platform": platform, "query": query, "untrusted_device_output": "",
        coverage: {"unparsed_lines_text": [f"retry password={MASK} by {known} from 192.0.2.4"], "other": ordinary},
        "other": {"unparsed_lines_text": [ordinary]},
        "unparsed_lines_text": [ordinary],
    }
    result = {"structuredContent": payload, "content": [{"type": "text", "text": json.dumps(payload)}]}

    cleaned = worker._redacted_result(result, (known,), helper_tool="ssh_read")

    for document in (cleaned["structuredContent"], json.loads(cleaned["content"][0]["text"])):
        assert document[coverage]["unparsed_lines_text"] == [f"retry password={MASK} by {MASK} from 192.0.2.4"]
        assert document[coverage]["other"] != ordinary
        assert document["other"]["unparsed_lines_text"] != [ordinary]
        assert document["unparsed_lines_text"] != [ordinary]
    assert "synthetic-K1" not in json.dumps(cleaned)


@pytest.mark.parametrize("platform,query,coverage", [
    pytest.param("cisco_xe", "version", "log_history", id="xe-version"),
    pytest.param("cisco_nxos", "log_messages", "log_summary", id="nxos-other-coverage"),
    pytest.param("arista_eos", "cpu", "log_summary", id="eos-cpu"),
])
def test_other_reads_keep_the_generic_redaction_of_the_field(platform, query, coverage):
    line = "retry password=synthetic-K1-other"
    payload = {"platform": platform, "query": query, "untrusted_device_output": "",
               coverage: {"unparsed_lines_text": [line]}}
    result = {"structuredContent": payload, "content": [{"type": "text", "text": json.dumps(payload)}]}
    cleaned = worker._redacted_result(result, (), helper_tool="ssh_read")
    assert cleaned["structuredContent"][coverage]["unparsed_lines_text"] != [line]
    assert "synthetic-K1" not in json.dumps(cleaned)


# --- 2. and 3. paged log reads: secrets learned between pages, audit and read agree ----------------------------

def nxos_target(monkeypatch, extra):
    replies = {"show version": (NXOS / "version.txt").read_text(),
               NXOS_LOG: (NXOS / "log.txt").read_text() + extra}
    monkeypatch.setattr(engine, "_exec_read", lambda auth, platform, cli, **kwargs: (0, replies[cli]))
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    return _target("cisco_nxos", "log_history")


def first_page(auth, parameters):
    page = engine.ssh_read(auth, "cisco_nxos", "log_history", parameters, 0, 1_000, None)
    assert page["ok"] and page["next_offset"] is not None, page
    return page


def decide(auth, parameters, page):
    """The audit's continuation check, the read itself and the public (audited) read of the next page."""
    arguments = {"platform": "cisco_nxos", "query": "log_history", "parameters": parameters,
                 "offset": page["next_offset"], "max_bytes": 1_000, "content_sha256": page["content_sha256"]}
    missing = engine._missing_continuation("ssh_read", auth, arguments)
    outcomes = []
    for read in (engine.ssh_read.__wrapped__, engine.ssh_read):
        try:
            outcomes.append(read(auth, "cisco_nxos", "log_history", parameters, page["next_offset"], 1_000,
                                 page["content_sha256"]))
        except engine.PaginationRefused as refused:
            outcomes.append(str(refused))
    return missing, outcomes


FILTERED = {"count": "40", "severity": "debugging"}


@pytest.mark.parametrize("learned,expired", [
    pytest.param("synthetic-K1-learned", True, id="secret-in-the-field"),
    pytest.param("synthetic-K1-elsewhere", False, id="unrelated-secret"),
])
def test_secret_learned_between_pages_expires_a_field_that_carries_it(monkeypatch, learned, expired):
    orphan = "  orphan diagnostic retry by synthetic-K1-learned"
    auth = nxos_target(monkeypatch, orphan + "\n")
    first = first_page(auth, FILTERED)
    assert first["log_history"]["unparsed_lines_text"] == [orphan]
    assert "synthetic-K1" not in first["untrusted_device_output"]

    later = dataclasses.replace(auth, output_secrets=(learned,))
    missing, outcomes = decide(later, FILTERED, first)
    if expired:
        assert missing == engine._SSH_SNAPSHOT_EXPIRED
        assert outcomes == [engine._SSH_SNAPSHOT_EXPIRED] * 2
    else:
        assert missing is None
        for page in outcomes:
            assert page["ok"] and page["pagination_source"] == "cached"
            assert page["log_history"]["unparsed_lines_text"] == [orphan]


@pytest.mark.parametrize("line,masked", [
    pytest.param(NXOS_PREFIX + "%VSHD-5-VSHD_SYSLOG_CONFIG_I: retry password=synthetic-K1-pw on port 22",
                 NXOS_PREFIX + f"%VSHD-5-VSHD_SYSLOG_CONFIG_I: retry password={MASK} on port 22", id="assignment"),
    pytest.param(NXOS_PREFIX + "%VSHD-5-VSHD_SYSLOG_CONFIG_I: logged command: username demo password synthetic-K1-u",
                 NXOS_PREFIX + f"%VSHD-5-VSHD_SYSLOG_CONFIG_I: logged command: username demo password {MASK}",
                 id="logged-command"),
])
@pytest.mark.parametrize("learned,expired", [
    pytest.param("synthetic-K1-late", True, id="secret-in-the-text"),
    pytest.param("synthetic-K1-elsewhere", False, id="unrelated-secret"),
])
def test_audit_and_read_judge_a_log_page_alike(monkeypatch, line, masked, learned, expired):
    auth = nxos_target(monkeypatch, f"{line}\n{NXOS_PREFIX}%KERN-3-SYSTEM_MSG: retry by synthetic-K1-late\n")
    parameters = {"count": "40"}
    pages = [first_page(auth, parameters)]
    while pages[-1]["next_offset"] is not None:
        pages.append(engine.ssh_read(auth, "cisco_nxos", "log_history", parameters, pages[-1]["next_offset"], 1_000,
                                     pages[0]["content_sha256"]))
    text = "".join(page["untrusted_device_output"] for page in pages).splitlines()
    assert masked in text and line not in text
    # serving the last page ended that snapshot; the next read starts a new one with the same content
    first = first_page(auth, parameters)
    assert first["content_sha256"] == pages[0]["content_sha256"]

    later = dataclasses.replace(auth, output_secrets=(learned,))
    missing, outcomes = decide(later, parameters, first)
    if expired:
        assert missing == engine._SSH_SNAPSHOT_EXPIRED
        assert outcomes == [engine._SSH_SNAPSHOT_EXPIRED] * 2
    else:
        assert missing is None
        for page in outcomes:
            assert page["ok"] and page["pagination_source"] == "cached"
            assert page["untrusted_device_output"] == pages[1]["untrusted_device_output"]


def test_eos_log_metadata_lines_expire_like_the_text(monkeypatch):
    """The EOS interface filter keeps its unreadable lines in the cached log metadata, not in the labels."""
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    auth = _target("arista_eos", "log_messages_range")
    key = ("eos-log-snapshot",)
    unreadable = EosUnreadableLines(["unrecognized log line naming Ethernet12 retry by synthetic-K1-eos"])
    engine._store_cached_ssh_output(key, 0, "Nov 18 12:23:26 host01 Ebra: %LINEPROTO-5-UPDOWN: x\n",
                                    auth.redaction_secrets, eos_log_metadata=("ok", unreadable))
    assert engine._load_continuation(key, auth, device_log=True) is not None
    unrelated = dataclasses.replace(auth, output_secrets=("synthetic-K1-elsewhere",))
    assert engine._load_continuation(key, unrelated, device_log=True) is not None
    related = dataclasses.replace(auth, output_secrets=("synthetic-K1-eos",))
    assert engine._load_continuation(key, related, device_log=True) is None
