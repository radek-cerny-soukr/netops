"""Class credential-attribute (1.0.19) on the Auditor paths (docs/security/secret-classes.md).

A FortiOS configuration with a field named like a credential that no other class knows (DERIVED in the syntax of the
FortiOS 7.6.8 SDN connector, netops-core/tests/fixtures/secret_value_probes.py) runs through the Auditor as an operator
runs it (`run` with the FortiOS catalog: JSON, text and SARIF reports and the store). The value reaches no report and
no stored record. The checks decide on the configuration itself; the evidence is masked last (engine._evidence).
"""
from __future__ import annotations

from netops_auditor import engine
from netops_auditor.store import Store
from test_gates import CANARY, text_of, written
from test_secret_value_probes import _forms, _run

SECRET = "PrbAudAttr7Kq2Lw9Xc4Vn8Bz1Hf3"
BLOCK = ("config system sdn-connector\n"
         "    edit \"k8s-prb\"\n"
         "        set type kubernetes\n"
         "        set server \"192.0.2.80\"\n"
         "        set server-port 6443\n"
         "        set service-account-key \"%s\"\n"
         "    next\n"
         "end\n" % SECRET)


def test_a_credential_attribute_value_reaches_no_report_or_store(tmp_path, capsys):
    config = written(tmp_path, text_of(CANARY) + BLOCK, "attribute.conf")
    store = tmp_path / "audit.sqlite3"
    blobs = [_run(capsys, config, store, "--json"), _run(capsys, config, store), _run(capsys, config, store, "--sarif")]
    with Store(store):
        pass
    blobs.append(store.read_bytes().decode("utf-8", "replace"))
    assert not [blob for blob in blobs if any(form in blob for form in _forms(SECRET))]


def test_the_evidence_masks_the_value_last_and_keeps_settings():
    masked = engine._credential_evidence({"attribute": "service-account-key", "value": SECRET, "object": "k8s-prb"})
    assert masked == {"attribute": "service-account-key", "value": engine.EVIDENCE_REDACTED, "object": "k8s-prb"}
    kept = {"attribute": "admin-ssh-password", "value": "enable", "setting": "set server-port 6443"}
    assert engine._credential_evidence(kept) == kept
    line = engine._credential_evidence({"entry": '    set service-account-key "%s"' % SECRET})["entry"]
    assert SECRET not in line and engine.EVIDENCE_REDACTED in line
    # idempotent
    assert engine._credential_evidence(masked) == masked
