"""The Core home of the response chain of the Helper redaction (1.0.24): the results are those pinned from H/sanitize of dev-1.0.24 (the logic of 1.0.23 with the HTTP masking fail-closed and the JSON fixes).

The expectations in fixtures/response_chain/pins.json were taken from the original functions over the same inputs (with
the layers of the role replaced by the stand-ins of response_chain_ops on both sides); this test does not import the
original role module. The explicit cases below state the main branches in plain words.
"""
import json
from pathlib import Path

import pytest

import response_chain_ops as ops
from netops_core.disclosure import response_chain as chain, response_floor as floor
from netops_core.disclosure.spans import Marked

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

PINS = json.loads((Path(__file__).parent / "fixtures" / "response_chain" / "pins.json").read_text(encoding="utf-8"))
NS = ops.new_ns()
SRC = Path(__file__).resolve().parents[1] / "src" / "netops_core"
GROUPS = sorted({case["group"] for case in PINS["cases"]})


@pytest.mark.parametrize("group", GROUPS)
def test_results_equal_the_pinned_results_of_the_original(group):
    cases = [case for case in PINS["cases"] if case["group"] == group]
    assert cases
    bad = [(case["op"], case["args"], ops.run(case["op"], case["args"], NS), case["out"])
           for case in cases if ops.run(case["op"], case["args"], NS) != case["out"]]
    assert bad == []


def test_constants_equal_the_pinned_constants_of_the_original():
    consts = PINS["constants"]
    assert floor._REDACTION_TOKEN.pattern == consts["_REDACTION_TOKEN"]
    assert list(floor._TOKEN_TEXTS) == consts["_TOKEN_TEXTS"]
    assert chain._SIMPLE_SNMP_VALUE.pattern == consts["_SIMPLE_SNMP_VALUE"]
    assert list(chain._WORKER_ANCHOR_ENDS) == consts["_WORKER_ANCHOR_ENDS"]
    from netops_core.disclosure import credential_steps
    assert credential_steps._PRIVATE_KEY_ARMOR.pattern == consts["_PRIVATE_KEY_ARMOR"]


def _outputs(operation):
    return [case["out"] for case in PINS["cases"] if case["op"] == operation]


def test_the_pins_cover_the_main_branch_of_every_operation():
    # a pinned result that is not a refusal and differs from the input proves that the success path ran
    for operation in ("redact_response", "redact_credentials", "snmp_response", "settle_response", "response_chain",
                      "account_credentials", "replace_known", "labeled", "attributes", "key_rests", "floor_response"):
        outs = [out for out in _outputs(operation) if not (isinstance(out, dict) and "error" in out)]
        assert outs, operation
    changed = [case for case in PINS["cases"] if case["op"] == "redact_response" and isinstance(case["out"], str)
               and case["out"] != case["args"][0]]
    assert len(changed) >= 10


def test_the_floor_masks_what_the_released_chain_hides():
    # today's rules leave `legacy=` visible; the released 1.0.8 order hides it, so the response hides it too
    # (the value of the explicit expectation is the result the original gave for this input, see the pins)
    assert chain.redact_response(ops.LAYERS, "password=hunter2 legacy=oldsecret keep=1") == (
        "password=[REDACTED] legacy=<REDACTED> keep=1")
    assert chain.redact_response(ops.LAYERS, "nothing to hide here") == "nothing to hide here"


def test_a_known_secret_is_masked_in_text_and_in_a_json_document():
    assert chain.redact_response(ops.LAYERS, "known1 appears with legacy=lg2 and password=known1", ("known1",)) == (
        "<REDACTED> appears with legacy=<REDACTED> and password=[REDACTED]")
    assert "known1" not in chain.redact_response(ops.LAYERS, '{"x": "known1", "y": "legacy=lg3"}', ("known1",))


def test_an_snmp_community_value_is_masked_by_range():
    assert chain.redact_snmp_credentials(ops.snmp_spans, "snmp community pubcomm tail") == "snmp community <REDACTED> tail"
    marked = chain._mark_snmp(ops.snmp_spans, "x community abc")
    assert isinstance(marked, Marked) and marked.spans == ((12, 15, "community"),)


def test_account_edits_follow_json_string_tokens():
    rules = ops.ACCOUNT_RULES
    text = '{"c": "username bob password secret2\\nenable secret top2"}'
    result = chain._account_credentials(rules, text)
    assert "secret2" not in result and "top2" not in result and result.startswith('{"c": "username bob password ')
    assert chain._account_credentials(rules, "no account text") == "no account text"


def test_a_raw_control_character_inside_a_json_string_is_masked_not_refused():
    # 1.0.24 (JSON fixes of the HTTP masking): a text that looks like JSON but is none (a raw control character in a string) is
    # masked by the same chain; 1.0.23 raised JSONDecodeError.
    text = '{"cfg": "{\\"legacy\\": \\"legacy=nested\\", \\"\r\nn\\": 1}", "k": "snmp community abc"}'
    result = chain.redact_response(ops.LAYERS, text, ("known1",))
    assert "nested" not in result and "community abc" not in result
    tab = chain.redact_response(ops.LAYERS, '{"a": "password=pw9 legacy=l9\tx"}')
    assert "pw9" not in tab and "l9" not in tab
    assert floor._json_value_floor('{"a": "legacy=v\tx", "b": 1}', [(1, 12)], None) == [(1, 12)]


def test_the_digest_of_a_text_is_sha256():
    assert floor.digest_text("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_the_response_chain_refuses_a_result_that_does_not_settle():
    def never_settles(value, normalized):
        return str(value) + "x"

    layers = chain.Layers(**{**ops.LAYERS.__dict__, "current": never_settles})
    with pytest.raises(ValueError, match="redaction could not be verified"):
        chain._settle_floor_result(layers, "text", ())


PEM_CONFIG = ("config vpn certificate local\n edit c1\n"
              f"  set private-key {_PEM_BEGIN} RSA PRIVATE KEY-----\nS3CRETBODYAAA\nS3CRETBODYBBB\n-----END RSA PRIVATE KEY-----\n"
              "  set comment harmless\n next\nend\n")
PEM_QUOTED = PEM_CONFIG.replace("private-key -----BEGIN", 'private-key "-----BEGIN').replace("KEY-----\n  set", 'KEY-----"\n  set')


def test_the_credential_steps_mask_credential_attribute_values_and_labeled_values():
    from netops_core.disclosure import credential_steps as steps
    text = "config system global\n    set admin-password abc123\n    set hostname fw1\nend\n"
    assert steps.credential_attributes(text) == (
        "config system global\n    set admin-password <REDACTED>\n    set hostname fw1\nend\n")
    assert steps.redact_labeled_values("routing_key: R0UT1NGK3Y tail") == "routing_key: <REDACTED> tail"


def test_the_step_serves_the_junos_display_set_form_without_a_fortios_context():
    from netops_core.disclosure import credential_steps as steps
    junos = 'set system root-authentication encrypted-password "S3CRETHASH"\nset system host-name r1\n'
    result = steps.credential_attributes(junos)
    assert "S3CRETHASH" not in result and "set system host-name r1\n" in result
    assert result == steps.credential_attributes(junos, False)
    indented = "  set admin-password abc123\n"   # an indented line is FortiOS only inside a config block
    assert steps.credential_attributes(indented) == indented


def test_the_fortinet_context_is_taken_before_any_edit_and_equals_the_neutral_step():
    from netops_core.plugins.ft.disclosure import credential_steps as forti
    from netops_core.disclosure import credential_steps as steps
    for text in (PEM_CONFIG, "config system global\n    set admin-password abc123\nend\n", "  set admin-password abc123\n",
                 'set system root-authentication encrypted-password "S3CRETHASH"\n'):
        assert forti.forti_credential_attributes(text) == steps.credential_attributes(text)
    assert "abc123" not in forti.forti_credential_attributes("config system global\n    set admin-password abc123\nend\n")


def test_a_private_key_in_a_masked_attribute_is_hidden_with_its_rest():
    from netops_core.disclosure import credential_steps as steps
    result = steps.credential_attributes(PEM_CONFIG)
    assert "S3CRETBODY" not in result and "BEGIN" not in result and "END RSA" not in result   # no part of the value
    assert result == ("config vpn certificate local\n edit c1\n  set private-key <REDACTED>\n<PRIVATE-KEY-REDACTED>\n"
                      "  set comment harmless\n next\nend\n")   # the harmless line after the block stays
    rests = steps.private_key_rests(PEM_CONFIG, True)
    assert len(rests) == 1 and PEM_CONFIG[rests[0][0]:rests[0][1]].startswith("S3CRETBODYAAA")
    assert PEM_CONFIG[rests[0][0]:rests[0][1]].endswith("-----END RSA PRIVATE KEY-----")
    # an unterminated block hides the rest of the text; a block that is not in a masked line is not this step's
    open_block = f"config vpn certificate local\n  set private-key {_PEM_BEGIN} PRIVATE KEY-----\nS3CRETBODYCCC\nS3CRETBODYDDD\n"
    assert "S3CRETBODY" not in steps.credential_attributes(open_block)
    assert steps.private_key_rests(f"{_PEM_BEGIN} PRIVATE KEY-----\nBODY\n", True) == []


def test_a_quoted_private_key_is_left_to_the_product_layer_and_nothing_of_it_remains():
    from netops_core.disclosure import credential_steps as steps
    assert steps.credential_attributes(PEM_QUOTED) == PEM_QUOTED   # the value spans lines: this step does not read it
    result = ops.product.redact(steps.credential_attributes(PEM_QUOTED))[0]
    assert "S3CRETBODY" not in result and "BEGIN" not in result and "END RSA" not in result
    assert result.endswith("  set comment harmless\n next\nend\n")


def test_ranges_on_a_dictionary_key_are_part_of_the_result():
    marked = chain._mark_snmp(ops.snmp_spans, {"x community abc": "plain"})
    (key,) = marked
    assert isinstance(key, Marked) and key.spans == ((12, 15, "community"),)
    assert ops.encode(marked, NS) == {"pairs": [[{"marked": "x community abc", "spans": [[12, 15, "community"]]}, "plain"]]}
    (decoded,) = ops.decode(ops.encode(marked, NS), NS)
    assert isinstance(decoded, Marked) and decoded.spans == key.spans
    plain = ops.encode({"x community abc": "plain"}, NS)
    assert plain == {"x community abc": "plain"}   # no range on a key: the plain form of the pins stays


def test_the_key_rests_pins_include_real_private_key_blocks():
    outs = [case["out"] for case in PINS["cases"] if case["op"] == "key_rests"]
    assert any(out for out in outs), "no pinned case hides the rest of a private key block"
    assert any(not out for out in outs)
    pem = [case for case in PINS["cases"] if case["op"] == "attributes" and case["args"] == [PEM_CONFIG]]
    assert len(pem) == 1 and "S3CRETBODY" not in pem[0]["out"] and "set comment harmless" in pem[0]["out"]


def test_the_new_modules_import_no_role_and_no_other_plugin():
    forbidden = ("netops_helper", "netops_auditor", "netops_admin", "netops.", "netops_core.plugins.", "proxy_sanitize")
    for path in (SRC / "disclosure" / "response_floor.py", SRC / "disclosure" / "response_chain.py"):
        imports = [line for line in path.read_text(encoding="utf-8").splitlines() if line.startswith(("import ", "from "))]
        assert not [line for line in imports if any(word in line for word in forbidden)], path
    for steps_path in (SRC / "disclosure" / "credential_steps.py", SRC / "plugins" / "ft" / "disclosure" / "credential_steps.py"):
        imports = [line for line in steps_path.read_text(encoding="utf-8").splitlines() if line.startswith(("import ", "from "))]
        assert not [line for line in imports if "netops_helper" in line or "plugins" in line.replace("plugins.ft", "")], steps_path
