"""EXOS log_history keeps diagnostic text and masks credential values at the SSH boundary."""

import json

import pytest

from netops import worker
from test_switch_health_exos_health import LOG, X435, captured, log_read, public  # noqa: F401


def test_log_history_preserves_events_and_masks_only_credential_values(public):
    community_event = (
        "11/20/2026 07:37:05.00 <Warn:SNMP.Master.AuthFail> "
        "SNMP access failed due to bad community name ({}) from 192.0.2.3\n"
    )
    radius_event = (
        "11/20/2026 07:37:04.00 <Info:CLI.Audit> CLI command: "
        "configure radius primary server 192.0.2.2 1812 client-ip 192.0.2.1 "
        "vr VR-Mgmt shared-secret encrypted {}\n"
    )
    repeated = next(
        line for line in (X435 / "log_warnings.txt").read_text().splitlines(keepends=True)
        if "<UNKNW:" in line and "Previous message repeated" in line
    )
    repeated = "11/20/2026 07:37:04.01" + repeated[repeated.index(" <"):]
    password = "synthetic-radius-ciphertext"
    community = "synthetic-snmp-community"
    real_capture = captured("log-port")
    public[1][LOG.format("memory-buffer", "info")] = (
        community_event.format(community) + repeated + radius_event.format(password)
        + real_capture.replace("total of 4", "total of 7")
    )

    result = log_read(public)

    assert result["ok"] and result["complete"]
    assert result["untrusted_device_output"] == (
        community_event.format("<REDACTED>") + repeated + radius_event.format("<REDACTED>")
        + real_capture.split("\n\n", 1)[0] + "\n"
    )
    assert result["log_history"]["selected_messages"] == 7
    assert result["log_history"]["unreadable_lines"] == 0


@pytest.mark.parametrize("interface", ["11", None], ids=["filtered", "unfiltered"])
@pytest.mark.parametrize("credential_line", [
    pytest.param("SNMP access failed due to bad community name ({}) from 192.0.2.4", id="community"),
    pytest.param("password: {} from 192.0.2.4", id="password"),
])
def test_log_history_preserves_unparsed_lines_without_duplicates(public, interface, credential_line):
    real_capture = captured("log-port")
    malformed = "Unparsed device log: " + credential_line + "\n"
    following = "Unparsed device log: additional diagnostic\n"
    public[1][LOG.format("memory-buffer", "info")] = (
        malformed.format("synthetic-unparsed-credential") + following
        + real_capture.replace("total of 4", "total of 6")
    )

    result = log_read(public, params={"interface": interface} if interface else None)

    assert result["ok"] and result["status"] == "incomplete" and not result["complete"]
    coverage = result["log_history"]
    assert coverage["device_messages"] == 6 and coverage["selected_messages"] == 4
    assert coverage["unreadable_lines"] == 2
    assert coverage["incomplete_reasons"] == ["log_capture_incomplete"]
    redacted = malformed.format("<REDACTED>")
    parsed_text = real_capture.split("\n\n", 1)[0] + "\n"
    assert result["untrusted_device_output"] == (parsed_text if interface else redacted + following + parsed_text)
    assert coverage["unparsed_lines_text"] == ([redacted, following] if interface else [])


def test_unparsed_credential_canary_survives_public_pagination(public):
    command = LOG.format("memory-buffer", "info")
    community, password = "synthetic-unparsed-community", "synthetic-unparsed-password"
    malformed = "Unparsed: bad community name ({}) from 192.0.2.4, password: {}\n"
    parsed = captured("log-port").split("\n\n", 1)[0] + "\n"
    public[1][command] = malformed.format(community, password) + parsed * 4 + (
        "\nA total of 17 log messages were displayed.\n"
    )
    options = {"params": {"interface": "11"}, "max_bytes": 1000, "full_response": True}
    first = log_read(public, **options)
    page = first["structuredContent"]
    assert page["ok"] and page["next_offset"] is not None
    cached = log_read(public, offset=page["next_offset"], content_sha256=page["content_sha256"], **options)
    assert cached["structuredContent"]["pagination_source"] == "cached"
    assert public[2].count(command) == 1

    expected = [malformed.format("<REDACTED>", "<REDACTED>")]
    for reply in (first, cached):
        assert reply["structuredContent"]["log_history"]["unparsed_lines_text"] == expected
        assert json.loads(reply["content"][0]["text"])["log_history"]["unparsed_lines_text"] == expected
        assert all(secret not in json.dumps(reply) for secret in (community, password))


def test_log_response_exception_only_preserves_the_exos_unparsed_path():
    known = "synthetic-boundary-credential"
    ordinary = "password: synthetic-ordinary-field-credential"
    payload = {
        "platform": "extreme_exos",
        "query": "log_history",
        "untrusted_device_output": "",
        "log_history": {"unparsed_lines_text": [f"Unparsed: {known} from 192.0.2.4"], "other": ordinary},
        "other": {"unparsed_lines_text": [ordinary]},
        "unparsed_lines_text": [ordinary],
    }
    result = {
        "structuredContent": payload,
        "content": [{"type": "text", "text": json.dumps(payload)}],
    }

    cleaned = worker._redacted_result(result, (known,), helper_tool="ssh_read")

    for document in (cleaned["structuredContent"], json.loads(cleaned["content"][0]["text"])):
        assert document["log_history"]["unparsed_lines_text"] == ["Unparsed: <REDACTED> from 192.0.2.4"]
        assert document["log_history"]["other"] != ordinary
        assert document["other"]["unparsed_lines_text"] != [ordinary]
        assert document["unparsed_lines_text"] != [ordinary]
    assert "synthetic-ordinary-field-credential" not in json.dumps(cleaned)
