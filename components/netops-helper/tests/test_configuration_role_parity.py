"""The rewired Helper `configuration` module answers the pinned cases of the released 1.0.23 module.

`fixtures/k_parity/configuration1.json` holds the inputs and the results recorded from the released module (refusals
with their text). The cases are replayed through the names of the role, which now reach the Core and the Fortinet
plugin: what the units return and refuse is what 1.0.23 returned and refused, masking included. The SHA-256 of the pin
file is part of the test, so a changed pin is a visible decision."""
import hashlib

import pytest

from netops_helper import configuration, plugin_host
from support import configuration1_cases as cases

STREAM = plugin_host.family_layer("fortinet", "disclosure.stream_redactor")
PIN_SHA256 = "c13b0b79f183d6c64136665ff927c151b7c61b5649dac6f7b21dd7659d67e556"
PINNED = cases.pinned()


def _role(name, args):
    args = list(args)
    r = cases.result
    if name == "quote_open":
        return r(STREAM._quote_open, *args)
    if name == "closing_quote":
        return r(STREAM._closing_quote, *args)
    if name == "credential_headers":
        return r(STREAM.credential_headers, *args)
    if name == "header_value_continues":
        return r(STREAM.header_value_continues, *args)
    if name == "cli_secret_positions":
        return r(lambda words, names: sorted(STREAM._cli_secret_positions(words, set(names))), *args)
    if name == "json_secrets":
        return r(lambda value: STREAM._mask_json_secrets(value, cases._mask), *args)
    if name == "published_userinfo":
        return r(STREAM._published_userinfo, *args)
    if name == "quoted_value":
        return r(STREAM._quoted_value, *args)
    if name == "public_value":
        return r(STREAM._public_value, *args)
    if name == "snmp_credential":
        return r(lambda context, field: STREAM._snmp_credential(tuple(context), field), *args)
    if name == "masked_value":
        return r(lambda values: STREAM._masked_value(values, cases._counter()), *args)
    if name == "stored_words":
        return r(configuration._stored_words, *args)
    if name == "project_released":
        return r(lambda value, platform, released: configuration.project_released(
            value, platform, released=released), *args)
    if name == "require_single_vdom":
        return r(configuration.require_single_vdom, *args)
    if name == "snapshot_profile":
        return r(configuration._snapshot_profile, *args)
    if name == "profile_redaction_version":
        return r(configuration.profile_redaction_version, *args)
    if name == "require":
        platform, ssh, permission, grant = args

        def go():
            auth, seen = cases._auth(ssh, grant)
            configuration.require(auth, platform, permission)
            return seen
        return r(go)
    if name == "scope":
        platform, ssh = args
        return r(lambda: (configuration.scope(cases._scope_auth(ssh), platform), "ok")[1])
    return None


def test_the_pins_are_the_recorded_ones():
    assert hashlib.sha256(cases.PIN.read_bytes()).hexdigest() == PIN_SHA256


NOT_ROLE_NAMES = {"redaction_tag", "snapshot_redaction_current", "content_digest", "snapshot"}


@pytest.mark.parametrize("name,index", [(name, i) for name, rows in sorted(PINNED.items()) if name not in NOT_ROLE_NAMES
                                        for i in range(len(rows))])
def test_the_role_answers_what_the_released_module_answered(name, index):
    args, expected = PINNED[name][index]
    assert _role(name, args) == expected


def test_the_units_of_the_role_are_all_replayed():
    replayed = {name for name in PINNED if _role(name, PINNED[name][0][0]) is not None}
    assert replayed == set(PINNED) - NOT_ROLE_NAMES


def test_redaction_tag_and_digest_of_the_role(monkeypatch):
    for key, secrets in [(args[0], args[1]) for args, _ in PINNED["redaction_tag"]]:
        expected = [out for args, out in PINNED["redaction_tag"] if args == (key, secrets)][0]
        monkeypatch.setattr(configuration, "_KEY", key.encode())
        assert cases.result(lambda: configuration._redaction_tag(secrets).hex()) == expected
