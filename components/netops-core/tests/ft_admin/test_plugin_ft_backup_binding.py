import pytest

from netops_core.plugins.ft.adapter import backup
from netops_core.api import Rejected
from ft_admin_pins import pin


def test_backup_binding():
    identity = dict(model="FGT60F", version="7.6.8", build=3744)
    # The released fixture uses a zero-padded synthetic device number.
    observed = dict(identity, serial=f"FGT60F{0:08d}")
    pin(backup._serial_binding(identity, None, lambda: observed, "fw.example", "FW.example"))
    with pytest.raises(Rejected) as refused:
        backup._serial_binding(identity, None, lambda: observed, "fw.example", "other.example")
    pin((refused.value.reasons, refused.value.reason_codes))
