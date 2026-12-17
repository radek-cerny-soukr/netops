import hashlib
from datetime import date

import pytest

from netops_core import domain_schema as domain
from netops_core import port_protection as ports
from netops_core import schema


def test_schema_boundary(tmp_path):
    assert schema.SchemaError is domain.SchemaError
    assert schema.ConfigInstance is domain.ConfigInstance
    path = tmp_path / "schema.json"
    raw = b'{"version": 1}\n'
    path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    assert domain.load_schema(path, lambda doc, sha: (doc, sha), digest) == ({"version": 1}, digest)
    with pytest.raises(domain.SchemaError, match="digest"):
        domain.load_schema(path, dict, "0" * 64)
    for invalid in (b'{"k":1,"k":2}', b'NaN', b'1e999', b'\xff'):
        path.write_bytes(invalid)
        with pytest.raises(domain.SchemaError):
            domain.load_schema(path, dict)
    assert domain.ConfigInstance("a", None, (("a", "key"),), None).key == "key"
    assert domain.ConfigInstance("b", None, (("a", "key"),), None).key == ""


def test_port_aliases_ranges_and_units():
    assert ports.port_name("eos", "E1.3") == "ethernet1"
    assert ports.port_name("ios", "E1") == "e1"
    assert ports.valid_protected_port("ios", "Gi1/0/1-3")
    assert ports.port_protected("ios", "GigabitEthernet1/0/3.5", ["Gi1/0/1-3"])
    assert not ports.port_protected("ios", "Gi1/1/2", ["Gi1/0/1-3"])
    assert not ports.valid_protected_port("nxos", "Eth1/3-1")
    assert ports.port_protected("junos", "ge-0/0/1", ["ge-0/0/1.2"])
    assert ports.port_protected("fabric_engine", "1/2", ["1/2/3"])
    assert not ports.port_protected("fabric_engine", "1/2", ["1/20/3"])
    assert ports.valid_protected_port("fortios", "S12345678901:port1")
    assert not ports.port_protected("fortios", "S12345678901:port1", ["S12345678902:port1"])
    assert ports.vlan_identifier(" 000 ") == "0"
    assert ports.vlan_identifier(" Data ") == "data"


def test_section_reasons_and_identity_step():
    for state, reasons in domain.REASONS.items():
        for reason in reasons:
            assert domain.SectionVisibility(state, reason).state == state
    with pytest.raises(ValueError):
        domain.SectionVisibility(domain.VISIBLE, "truncated")
    assert domain.SSHStep("version", identity=True).identity
    assert not domain.SSHStep("status").identity


def test_finding_wire_format_and_fingerprint():
    args = ("rule", 2, "tenant", "device", "port", "high", "fakt", "section", 7)
    finding = domain.Finding(*args, evidence=(("up", True),))
    digest = hashlib.sha256(b"rule\x1f2\x1ftenant\x1fdevice\x1fport").hexdigest()
    assert finding.as_dict() == {
        "rule_id": "rule", "rule_version": 2, "tenant": "tenant", "device": "device",
        "object_key": "port", "severity": "high", "class": "fakt", "section": "section",
        "line": 7, "evidence": {"up": True}, "fingerprint": digest,
    }
    assert domain.Finding(*args, identity_fingerprint="prior").fingerprint() == "prior"
    with pytest.raises(domain.FingerprintError):
        domain.fingerprint_of("rule", 2, "tenant", "device", "a\x1fb")


def test_read_plan_and_public_result():
    spec = domain.ReadSpec("info", "health", ("cpu",), {"id": "1"}, ("identity",), 2, "https")
    plan = domain.with_identity("version", (spec,))
    assert domain.with_identity("version", plan) is plan
    assert plan[0].source("os") == {"transport": "ssh", "platform": "os", "query": "version"}
    assert spec.wire() == {"id": "info", "query": "health", "fields": ("cpu",),
                           "parameters": {"id": "1"}, "requires": ("identity",), "cost": 2, "transport": "https"}
    result = domain.ReadResult(spec, "partial", reason="unparsed", text="  empty\n\n", rc=1)
    assert result.public("os") == {
        "id": "info", "source": {"transport": "https", "monitor": "health"}, "status": "partial",
        "duration_ms": None, "observed_at": None, "fields": ["cpu"],
    }
    assert domain.refused_lines(result) == ["empty"]
    assert domain.refused_lines(domain.ReadResult(spec, "failed", reason="timeout", text="empty")) is None
    facts = domain.DeviceFacts(answered_reads={"info": "empty"})
    facts.missing.append(domain.missing("cpu", "unparsed"))
    assert not domain.DeviceFacts().missing
    assert domain.expiry_state("2026-01-31", today=date(2026, 1, 1)) == "expiring"


@pytest.mark.parametrize("changes", [{"requires": ("later",)}, {"id": "identity"}, {"cost": True},
                                     {"cost": 31}, {"transport": "other"}, {"fields": ()}])
def test_reject_invalid_read(changes):
    values = {"id": "info", "query": "health", "fields": ("cpu",)}
    with pytest.raises(ValueError, match="invalid overview read declaration"):
        domain.with_identity("version", (domain.ReadSpec(**(values | changes)),))
