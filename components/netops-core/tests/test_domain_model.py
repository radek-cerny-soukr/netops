import json
from dataclasses import FrozenInstanceError, asdict

import pytest

from netops_core import domain_model as model, inputs, inventory, jsontext, validation


def test_device_round_trip_and_shared_diagnostics(tmp_path):
    entry = model.Device("edge", "cisco_ios", "192.0.2.1", 22, "internal", None, None, None, {}, {})
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({"version": 2, "devices": [asdict(entry)]}), encoding="utf-8")
    assert inventory.Device is model.Device
    assert inventory.load(path) == (entry,)
    assert model.checked_device(0, asdict(entry)).consumers() == ("auditor", "helper")
    with pytest.raises(FrozenInstanceError):
        entry.name = "other"
    with pytest.raises(validation.ValidationError) as caught:
        model.checked_device(0, dict(asdict(entry), port=True))
    assert type(caught.value) is inventory.InventoryError
    assert caught.value.diagnostic == ("inventory.devices[].port", "optional-port")


def test_regular_input_limit_and_link_policy(tmp_path):
    path = tmp_path / "input"
    path.write_bytes(b"abc")
    link = tmp_path / "link"
    link.symlink_to(path)
    assert model.InputError is inputs.InputError
    assert model.read_regular(link, 3) == b"abc"
    with pytest.raises(OSError):
        model.read_regular(link, 3, follow=False)
    with pytest.raises(model.InputError, match="larger than 2 bytes"):
        model.read_regular(path, 2)
    with pytest.raises(model.InputError, match="not a regular file"):
        model.read_regular(tmp_path, 3)


def test_keys_are_unique_within_each_object():
    text = r'[{"x":"\ud83d\ude00"},{"x":2}]'
    assert jsontext.loads(text) == jsontext.parse(text.encode()) == [{"x": "😀"}, {"x": 2}]
    repeated = r'{"outer":{"x":1,"\u0078":2}}'
    with pytest.raises(jsontext.JsonError) as caught:
        jsontext.loads(repeated)
    assert str(caught.value) == 'duplicate key "x"'
    with pytest.raises(json.JSONDecodeError):
        jsontext.loads("{")


@pytest.mark.parametrize(("raw", "reason"), [
    (b'{"outer":{"hidden":1,"hidden":2}}', "repeats a key within one JSON object"),
    (b'{"x":', "is not UTF-8 JSON"),
    (b'\xff', "is not UTF-8 JSON"),
    (br'"\ud800"', "holds an unpaired surrogate escape"),
    (b"[" * 100000 + b"]" * 100000, "is nested too deeply"),
])
def test_byte_input_reports_only_the_reason(raw, reason):
    with pytest.raises(jsontext.JsonRefused) as caught:
        jsontext.parse(raw)
    assert caught.value.why == str(caught.value) == reason


@pytest.mark.parametrize(("text", "message"), [
    (r'"\udfff"', "a string holds an unpaired surrogate escape"),
    ("[" * 100000 + "]" * 100000, "nesting is too deep"),
])
def test_text_input_codec_errors(text, message):
    with pytest.raises(jsontext.JsonError) as caught:
        jsontext.loads(text)
    assert str(caught.value) == message
