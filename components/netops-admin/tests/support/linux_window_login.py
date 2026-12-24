"""An external login inside the open safeguard window, for live tests of Linux Admin only.

The product verifies the logins of its own two accounts and has no key of any other one. A live test that changes
accounts or keys also proves that somebody else can still log in, while the guard can still return the change.
"""

from __future__ import annotations

from contextlib import contextmanager

from netops_core.plugins.lx.adapter import transaction


@contextmanager
def external_login(login):
    """Call login() before each confirmation. It makes new logins (the administrator's account, for a key change also
    with that key) and returns whether all of them worked; False or an exception leaves the return to the guard. The
    time it takes counts against the confirmation margin, which Executor.confirm checks after it."""
    original = transaction.Executor.confirm

    def confirm(self, tx, change):
        try:
            worked = login()
        except Exception:  # any failed login means no confirmation
            worked = False
        if worked is not True:
            return self.await_expiry(tx, change, "linux_external_login_failed")
        return original(self, tx, change)

    transaction.Executor.confirm = confirm
    try:
        yield
    finally:
        transaction.Executor.confirm = original
