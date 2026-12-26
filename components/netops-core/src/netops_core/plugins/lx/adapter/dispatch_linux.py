"""Linux part of the Admin dispatch: the kind of a guarded change in the limits of the role."""

from __future__ import annotations


def counted_kinds():
    """The kind of the journal records whose changes count in the limits."""
    from . import linux_admin

    return (linux_admin.KIND,)
