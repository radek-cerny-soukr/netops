"""FortiADC CLI refusal recognition used by the profile path."""
from __future__ import annotations

import pytest

from netops_core.plugins.ft.plan import fortiadc


@pytest.mark.parametrize(("text", "found"), [
    ("Command fail. Return code -1", True), ("command parse error before 'x'", True),
    ("Unknown action 0", True), ("Value parse error", True), ("adc-lab (pool_member) # ", False), ("", False),
])
def test_cli_error_recognises_refusals(text, found):
    assert (fortiadc.cli_error(text) is not None) is found
