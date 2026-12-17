"""Malformed collector arguments, configuration and audit data stay out of errors."""
import json

import pytest

from netops_core import api, transport_rest, transport_ssh
from netops_auditor import collect, query, store, suppressions

MARK = "AUDIT_INPUT_CANARY"


@pytest.mark.parametrize("check, args, error", [
    (transport_ssh.checked_command, ("line\n" + MARK,), api.CollectError),
    (transport_rest.checked_text, ("source", [MARK]), api.CollectError),
    (transport_ssh.checked_platform, (MARK, collect.SSH_STEPS), api.CollectError),
    (transport_rest.checked_timeout, (MARK,), api.CollectError),
    (transport_rest.checked_budget, (MARK,), api.CollectError),
    (transport_rest.checked_tls_fingerprint, (MARK,), api.CollectError),
    (collect.missing_sections, ("", ["config " + MARK], "fortios"), collect.CollectError),
    (store._checked_text, ("request", [MARK]), store.StoreError),
    (query._checked_text, ("note", [MARK]), query.QueryError),
    (suppressions._checked_tenant, ([MARK],), suppressions.SuppressionError),
    (suppressions._checked_text, (0, "reason", [MARK]), suppressions.SuppressionError),
    (suppressions._checked_version, (0, MARK), suppressions.SuppressionError),
    (suppressions._checked_moment, (0, "expires", MARK), suppressions.SuppressionError),
])
def test_invalid_input_is_absent_from_the_error(check, args, error):
    with pytest.raises(error) as caught:
        check(*args)
    assert MARK not in str(caught.value)


@pytest.mark.parametrize("document", [
    [MARK],
    {"version": MARK},
    {"version": 2, "tenant": "example", "suppressions": {"note": MARK}},
    {"version": 2, "tenant": "example", "suppressions": [[MARK]]},
    {"version": 2, "tenant": [MARK], "suppressions": []},
])
def test_suppression_error_never_echoes_the_document(tmp_path, document):
    path = tmp_path / "suppressions.json"
    path.write_text(json.dumps(document))
    with pytest.raises(suppressions.SuppressionError) as caught:
        suppressions.load(path, "example")
    assert MARK not in str(caught.value)
