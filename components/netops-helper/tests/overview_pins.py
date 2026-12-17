"""SHA-256 of the complete adapter plans and DeviceFacts captured with Helper 1.0.23."""

from dataclasses import asdict
import hashlib
import json
from pathlib import Path


def check_pin(case, value):
    pins = json.loads((Path(__file__).parent / "fixtures/overview_adapters_1_0_23.json").read_text())
    encoded = json.dumps(value, default=asdict, sort_keys=True).encode()
    assert hashlib.sha256(encoded).hexdigest() == pins[case], case
