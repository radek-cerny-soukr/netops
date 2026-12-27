"""Legacy EOS refusal through the shared Switch Engine (EXOS) safeguard cleanup."""
from pathlib import Path
import subprocess
import sys

import pytest


def test_eos_cycle_refusal_on_cleanup_access_error(tmp_path):
    subprocess.run([sys.executable, "-B", __file__, str(tmp_path)], check=True)


def check_refusal(path):
    from fake_eos import FakeEos
    from legacy_cycle import legacy_cycle
    from netops_admin import gate
    from netops_core.plugins.ar.adapter import eos_cycle, exec_eos
    from netops_admin.access import AccessError
    from test_eos import make_runtime, steps
    from test_eos_eos_port_maintenance_r2 import PORT, apply, bounce, preview

    class SlowEos(FakeEos):
        failed_reads = 0

        def check_query(self, command):
            if self.timer and command == f"show interfaces {PORT} status":
                # Leave less than the bounce budget, but enough time to remove the timer.
                self.advance(30)
            return super().check_query(command)

        def sessions_json(self):
            if self.timer and self.uptime >= 30:
                self.failed_reads += 1
                raise AccessError("session read failed", accepted_lines=1)
            return super().sessions_json()

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    with pytest.MonkeyPatch.context() as changes:
        legacy_cycle.__wrapped__(changes)
        device = SlowEos()
        runtime = make_runtime(path / "cleanup", device)
        plan = preview(runtime, eos_cycle.BOUNCE, bounce())
        record = apply(runtime, eos_cycle.BOUNCE, bounce(), plan)
        # EOS catches both the failed cleanup read and the failed absence check.
        assert device.failed_reads == 2
        assert "cycle_refused" in steps(record) and "safeguard_removal_unverified" in steps(record)
        assert "change_start" not in steps(record)
        assert (record["result"], record["reason"]) == ("unknown", "safeguard cleanup unverified")

        # Also exercise a read error escaping the adapter at the plugin boundary.
        def remove_safeguard(access, record, spec):
            exec_eos.sessions(access)
            pytest.fail("the session read should have failed")

        changes.setattr(exec_eos, "remove_safeguard", remove_safeguard)
        device = SlowEos()
        runtime = make_runtime(path / "propagation", device)
        plan = preview(runtime, eos_cycle.BOUNCE, bounce())
        with pytest.raises(AccessError) as caught:
            apply(runtime, eos_cycle.BOUNCE, bounce(), plan)
        assert device.failed_reads == 1
        assert type(caught.value) is AccessError
        assert str(caught.value) == "session read failed"
        assert caught.value.accepted_lines == 1


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "netops-admin/tests"))
    check_refusal(Path(sys.argv[1]))
