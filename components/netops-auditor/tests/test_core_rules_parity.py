"""Release 1.0.23 pins from components tree add81f08d5d379300d7de7bb520c2d64d24f209c, updated for EXOS in 1.0.25."""
import hashlib
import json
from dataclasses import asdict

import pytest

from support.fortinet import checks_fortiadc
from netops_auditor import engine, state
from netops_auditor.plugin_host import xt_layer
from netops_core.plugins.ft.identity import fortios as l1_fortios
from test_cli import dirty_text
from test_rule_status import EXOS_BASE

l1_exos = xt_layer("audit.l1_exos")

# Raw catalog bytes and canonical decoded rule definitions.
CATALOGS = {
    "arista-eos": ("433f0618b4dc7b168617128071a7b4df9b5d1d5cbbf0720ab38b9e2d79f10182",
                    "805ed33a5685fef6bead92253b7d252db003eb7a1af69c946d2c1cd3eb62ddec"),
    "cisco-ios": ("66069bd40090042876f5c3c17498696130e25ab51fa420395413b290f9574b85",
                   "9b6c18c8019460cb91b4d73cab647a96dfa6546dc82f8559d8fe8198dacebb6c"),
    "cisco-nxos": ("aa436bbaad90d1427a02bb385bb7e0a726ce4e2c73f0aef5122ecf44e0c51b75",
                    "c8797df20ce0f4c28d1c231826da1f8fea2899b0beffe9eadaaaf7a0e49a969b"),
    # Before the 1.0.25 Switch Engine reference update, raw and decoded respectively:
    # f3eb352159712839c37c44807ca0e43cbe56fe930eace13ec35d4a695e83d146
    # 15007264914c6305a8379a7b8b9ef1d5f7e48cbd48519467ee742d86a3c09364
    "exos": ("a48befb22da1a18c6a87e4cddf5f0060cb3e0f644b0186a636ca1ae3d03f1937",
              "f9e16c59f5fd2e624653e2844df7df2c695e797dc9ed12d8bfaad3c25023b8d0"),
    "fabric-engine": ("64b102b16ca5ee3869dcaf255bcc911836096efd4acf7e0bb2ca484c800371ab",
                       "23aef745a3537cb74ff09e6129d945710f37d7c2c48842736426190fcd344f05"),
    "fortiadc": ("8c12b28afb634c7f95ef936700c6de8adcc927ec8cb11575712ad6aa96b2fa63",
                  "5487deba2d732f05b202b4dbf7973c7ca51cec12f6be9efa62597e7d414942f9"),
    "fortios": ("a7bced097e95dbdcd9f247bdbe9a1f1529476b5760b42b31ff7027cb56ede18b",
                 "38462584cc9722a236a72a3a21ce95a78cce2c3134188465767d40d01e55ba93"),
    "fortiswitch": ("898740af63e29a629ed96e3891122cd0503a12d83a99b618d2bf609e9551818e",
                     "cbac3574def922338ad2d3e965e70aaf0cb83b6a1e742717ea91bcdbccff300a"),
    "juniper-junos": ("845b4874d456ba5ab1acee4c83275426a67478505f6763906a5d17c22e3bb2b5",
                       "41828d2cef5fe4afd737d1e8f19369c95fe76d944287231e84f41131de61e947"),
    # Before the Fedora texts (remediation, known_false_positives) of three services rules in 1.0.27, raw and decoded:
    # 1ce28731d288a165d1cb051f563be11b7ce081f12c75929f5f2a23a2322ba778
    # 957acb7317d3fc0234496f3d8bb964967557ab4996770697bf4ce07725caf8e4
    # The Linux pins include revised guidance for time sources, remote logging and security updates.
    # Before the changes to linux.logging.no-remote (known_false_positives), raw and decoded:
    # cbb7c8342140f2ddae197c4b7d8408f8341cc19a46f9613c2a7a5a8412eb7051
    # 2da0122f0dcffaed34e596b087986bf1d8135984774d3a9ce57dfe184fb3e6da
    "linux": ("4098063c13fb12c688e84623bae3d19845aa2c71ac11b4cf10fefca0e8fb557f",
               "f245b17cd411ce5cfe0cbf754b7caeaaa34a9a27b3fa1f114542c409edb60d83"),
    "ruckus": ("42f11eab11ca6c6439d36cb900492cd362503b53be628f75de3d458326ab2ce1",
                "27aa9ef6c8e74d761b7d40b322a1d8dff3ec79e6e444f9163a640c0b05c25505"),
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def test_catalogs():
    assert engine.available_platforms(require_all=True) == tuple(CATALOGS)
    for name, (raw, decoded) in CATALOGS.items():
        rules, actual = engine.load_catalog_digest(name)
        assert actual == raw
        assert digest(list(map(asdict, rules))) == decoded
        assert engine.run_platform(f"{name}:1:{raw}") == name


@pytest.mark.parametrize("name, expected", [
    ("fortios", "74c814cba039500d527f20188799065dde9502b14fd7b8aa0f4fc04e1e7df70a"),
    ("exos", "b9573199489daef103cfb7f1ca16e3b2632921e288fb134d207344fe71734703"),
])
def test_evaluation(name, expected):
    tree = l1_fortios.parse(dirty_text()) if name == "fortios" else l1_exos.parse(EXOS_BASE)
    findings, states = engine.evaluate(tree, "tenant", "device", engine.load_catalog(name))
    assert digest([[f.as_dict() for f in findings], states]) == expected


def test_persisted_coverage():
    statuses = {
        checks_fortiadc.FACTORY_RULE: dict(status="not-evaluated", reason=checks_fortiadc.REASON_FACTORY, required=True),
        "a": dict(status="evaluated", reason="", required=True),
        "b": dict(status="evaluated", reason="", required=True),
        "c": dict(status="unsupported", reason="scope", required=True),
        "d": dict(status="not-evaluated", reason="not-applicable: mode", required=False),
    }
    rows = [{"rule_id": key} for key in ("a", state.SCOPE_MARKER, "exos.snapshot.incomplete")]
    assert digest(state.coverage(rows, statuses)) == "897f6765ce7c456bd9a09d19d6fabeb0bfd9ca16490668f9389ba99b8bbd7e84"
    assert not state.evaluation_complete(rows)
    assert state.unevaluated_rules(statuses) == {checks_fortiadc.FACTORY_RULE, "c", "d"}
