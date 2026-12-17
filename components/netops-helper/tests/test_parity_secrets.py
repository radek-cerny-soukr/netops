"""Synthetic secrets stay out of the Helper's answers, errors, audit and truncated answers (parity with 1.0.23).

Every case runs a real Helper path (SSH read path, FortiOS REST and Wi-Fi reads, schema read, FortiOS configuration read
and comparison) with the device replaced by the repository's own stand-ins and a synthetic secret planted in the device
text. The answer, the refusal text, the audit events and the rest of what leaves the Helper are searched for the secret.
The 1.0.23 expectations of the same paths are compared in test_query_replay.py, test_engine_wifi_schema_parity.py and
test_engine_config_parity.py; this file states the absolute rule and does not depend on a stored digest.
"""
from dataclasses import replace
import json

import pytest

import netops_helper.engine as engine
from netops_helper import configuration
from support import query_replay, wifi_schema_cases as C
from test_config_fortinet_secret_values import SECRETS
from test_engine_wifi_schema_parity import _replay_schema, _replay_wifi
from test_error_branches_helper_config_read import CONFIG, SMALL, STATUS, _device, _fortios, _no_snapshots  # noqa: F401

RECORDS = query_replay.load("zaznamy.json", "zaznamy")
BOUNDARIES = query_replay.load("hranice.json", "pripady")
CAPTURES = {case["id"]: case for case in RECORDS}
SECRET_CASES = [case for case in BOUNDARIES if case["input"]["transformation"] == "tajemstvi"]
REST_SECRETS = (C.TOKEN, C.PASSWORD)


def _flat(value):
    return json.dumps(value, ensure_ascii=False, default=repr, sort_keys=True)


def _planted(value):
    """The synthetic REST secrets that appear in a scenario's device-side input."""
    return [secret for secret in REST_SECRETS if secret in _flat(value)]


WIFI_PLANTED = {item[0] for item in C.SCENARIOS if _planted(item[3])}
SCHEMA_PLANTED = {item[0] for item in C.SCHEMA_SCENARIOS if _planted(item[2])}


def test_there_are_secret_cases_for_every_recorded_platform():
    assert len(SECRET_CASES) == 12
    assert {case["binding"]["platform"] for case in SECRET_CASES} == {
        case["binding"]["platform"] for case in RECORDS}


@pytest.fixture
def hashed(monkeypatch):
    """What the recorder hashes (audit fields before their digest, responses, the final observation), as read."""
    seen = []
    real = query_replay.record.sha_obj

    def spy(value):
        seen.append(_flat(value))
        return real(value)
    monkeypatch.setattr(query_replay.record, "sha_obj", spy)
    return seen


@pytest.mark.parametrize("case", SECRET_CASES, ids=[case["id"] for case in SECRET_CASES])
def test_ssh_read_never_returns_or_audits_a_planted_secret(case, hashed):
    base = CAPTURES[case["input"]["base_path"]]
    planted = dict(query_replay.record.mutace(query_replay._capture(base["input"])))["tajemstvi"]
    assert query_replay.record.TAJEMSTVI.search(planted), "the case plants no synthetic secret"
    assert query_replay.record.sha_bytes(planted.encode()) == case["input"]["sha256"]
    actual = query_replay._observe(case, CAPTURES)
    assert actual["masking"]["changed"] is True
    assert actual["masking"]["secret_in_masked"] is False
    path = actual["query_path"]
    # Without the `show version` of the same device (3 of the 12 cases) the recording has no query path either.
    assert path["available"] is base["query_path"]["available"]
    for mode in ("standard", "strict") if path["available"] else ():
        answer = path[mode]
        assert "error" not in answer, (mode, answer.get("error"))
        assert answer["secret_in_text"] is False, mode
        assert answer["audit"], f"{mode}: the read left no audit event"
    # The arguments of the audit and of every answer, before they become digests, hold no planted secret.
    assert hashed and not [text for text in hashed if query_replay.record.TAJEMSTVI.search(text)]
    # The observation holds digests and flags only. The recorder's own pattern of the planted secrets must not match.
    assert not query_replay.record.TAJEMSTVI.search(_flat(actual))


@pytest.mark.parametrize("scenario", C.SCENARIOS, ids=[item[0] for item in C.SCENARIOS])
def test_rest_and_wifi_reads_never_return_a_planted_secret(scenario, monkeypatch):
    # Every scenario runs with the token and the password in the credentials of the path; some also plant them in the
    # device records, and those must have been replaced (the answer differs from the planted records).
    assert (C.auth().fortios_rest_token, C.auth().secret) == REST_SECRETS
    result, _ = _replay_wifi(scenario, monkeypatch)
    text = _flat(result)
    assert not [secret for secret in REST_SECRETS if secret in text]
    if scenario[0] in WIFI_PLANTED:
        assert "error" not in result and "<REDACTED" in text


@pytest.mark.parametrize("scenario", C.SCHEMA_SCENARIOS, ids=[item[0] for item in C.SCHEMA_SCENARIOS])
def test_schema_reads_never_return_a_planted_secret(scenario, monkeypatch):
    assert (C.auth().fortios_rest_token, C.auth().secret) == REST_SECRETS
    result, _ = _replay_schema(scenario, monkeypatch)
    assert not [secret for secret in REST_SECRETS if secret in _flat(result)]
    if scenario[0] in SCHEMA_PLANTED:
        assert "error" not in result and "<REDACTED" in _flat(result)


def test_the_scenarios_that_plant_secrets_in_device_data_are_the_known_ones():
    assert WIFI_PLANTED == {"rest_secrets_in_records"}
    assert SCHEMA_PLANTED == {"schema_streamed_capture"}
    scenario = next(item for item in C.SCENARIOS if item[0] == "rest_secrets_in_records")
    assert sorted(_planted(scenario[3])) == sorted(REST_SECRETS)


SECRET_CONFIG = (CONFIG + f"""config system admin
    edit "operator"
        set password ENC {SECRETS["admin-password"]}
    next
end
config system snmp community
    edit 1
        set name "{SECRETS["snmp-community"]}"
    next
end
config vpn ipsec phase1-interface
    edit "branch"
        set psksecret ENC {SECRETS["psk"]}
    next
end
config user radius
    edit "radius"
        set secret ENC {SECRETS["radius"]}
    next
end
""")
CONFIG_SECRETS = tuple(SECRETS[name] for name in ("admin-password", "snmp-community", "psk", "radius"))


@pytest.fixture
def audit(monkeypatch):
    events = []
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: events.append([args, kwargs]))
    return events


def _answers(wire, text):
    _device(wire, {"get system status": [0, STATUS], "show": [0, text], "show full-configuration": [0, text]})


def _planted_config(text):
    return [secret for secret in CONFIG_SECRETS if secret in text]


def _audit_arguments(audit):
    """The real arguments of every audit call (before any digest): (event, fields)."""
    return [(args[0], kwargs) for args, kwargs in audit]


@pytest.mark.parametrize("platform", ["fortios", "fortinet"])
def test_configuration_read_masks_planted_secrets_in_answer_and_audit(wire, audit, tmp_path, monkeypatch, platform):
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(tmp_path / "history"))
    assert len(_planted_config(SECRET_CONFIG)) == len(CONFIG_SECRETS)
    _answers(wire, SECRET_CONFIG)
    auth = replace(_fortios(), read_inventory={"config_access": ("read", "compare")})
    result = engine.config_read(auth, platform, "all", True, redaction="full")
    text = _flat([result, audit])
    assert "port1" in text
    assert not _planted_config(text)
    assert "<REDACTED" in _flat(result)
    # started and finished, each with the real arguments of the audit call
    events = _audit_arguments(audit)
    assert [event for event, _ in events] == ["config_read", "config_read"]
    assert [fields["status"] for _, fields in events][0] == "started"
    assert len(events) == 2 and "status" in events[1][1]


def test_configuration_comparison_and_pages_do_not_return_planted_secrets(wire, audit, tmp_path, monkeypatch):
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(tmp_path / "history"))
    auth = replace(_fortios(), read_inventory={"config_access": ("read", "compare")})
    _answers(wire, SECRET_CONFIG)
    first = engine.config_read(auth, "fortios", "all", True, redaction="full", limit=60)
    _answers(wire, SECRET_CONFIG.replace("192.0.2.1", "192.0.2.9"))
    second = engine.config_read(auth, "fortios", "all", True, redaction="full")
    page = engine.config_read(auth, "fortios", "all", True, redaction="full", limit=60, snapshot_id=first["snapshot_id"],
                              offset=first.get("next_offset"), content_sha256=first.get("content_sha256"))
    diff = engine.config_diff(auth, "fortios", first["snapshot_id"], second["snapshot_id"])
    text = _flat([first, second, page, diff, audit])
    assert first.get("next_offset") is not None
    assert audit, "the reads left no audit event"
    assert not _planted_config(text)
    assert configuration._SNAPSHOTS


BIG = SECRET_CONFIG + "".join(f"config system interface\n edit port{i}\n set alias v\n next\nend\n" for i in range(400))
# input -> the refusal the read must end with (the output is withheld, never truncated into an answer)
WITHHELD_INPUTS = {
    "beyond-the-byte-limit": (BIG, "configuration capture-limit-exceeded; output withheld"),
    "unexpected-banner": ("unexpected device banner\n" + SECRET_CONFIG,
                          "configuration redaction-unverifiable at line 1; output withheld"),
    "cut-off-before-the-last-end": (SECRET_CONFIG.rsplit("end", 1)[0],
                                    "configuration stream-incomplete at line 24 in config user radius; output withheld"),
}


@pytest.mark.parametrize("name", list(WITHHELD_INPUTS))
def test_a_withheld_configuration_gives_its_reason_and_never_quotes_a_planted_secret(wire, audit, tmp_path, monkeypatch, name):
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(tmp_path / "history"))
    text, reason = WITHHELD_INPUTS[name]
    assert len(_planted_config(text)) == len(CONFIG_SECRETS)
    _answers(wire, text)
    auth = replace(_fortios(SMALL), read_inventory={"config_access": ("read", "compare")})
    with pytest.raises(ValueError) as refused:  # any other exception propagates
        engine.config_read(auth, "fortios", "all", True, redaction="full")
    assert str(refused.value) == reason
    assert not _planted_config(_flat([str(refused.value), audit]))
    events = _audit_arguments(audit)
    assert [event for event, _ in events] == ["config_read", "config_read"]
    assert events[0][1]["status"] == "started"
    assert events[1][1]["status"] == "failed" and events[1][1]["detail"] == "ValueError"
