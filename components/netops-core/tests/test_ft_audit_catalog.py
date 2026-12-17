"""FortiOS audit snapshots identify the catalog by the digest of its raw bytes."""

import hashlib
import json
from importlib.resources import files


def test_fortios_catalog_preserves_rules_and_digest():
    data = files("netops_core.plugins.ft.audit").joinpath("fortios.json").read_bytes()
    catalog = json.loads(data)
    assert catalog["platform"] == "fortios"
    assert len(catalog["rules"]) == 43
    assert hashlib.sha256(data).hexdigest() == "a7bced097e95dbdcd9f247bdbe9a1f1529476b5760b42b31ff7027cb56ede18b"
