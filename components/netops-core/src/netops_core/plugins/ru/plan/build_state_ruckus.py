"""Ruckus Unleashed branches of the plan step that holds the state before and after a change (A/engine_build_state).

The role asks these functions at the place of each former branch. ``p`` is the state that the steps of one plan share.
A function whose branch does not apply returns the value it was given, a neutral value, or does nothing. The functions
of the role arrive as parameters. Errors are ``netops_core.api`` errors, which the role translates.
"""

from __future__ import annotations

from . import ruckus


def create_defaults(p) -> None:
    if (p.platform, p.profile.table) == ("ruckus", ruckus.TABLE):
        p.changes.setdefault("service", "disabled")


def without_reference(p) -> None:
    if p.platform == "ruckus" and p.profile.table in ruckus.management.CREATED_WITH_REFERENCE:
        p.after.pop(ruckus.management.CREATED_WITH_REFERENCE[p.profile.table], None)


def create_security(p, assign) -> None:
    if p.platform == "ruckus" and p.profile.table == ruckus.TABLE:
        security = (ruckus.restoration_security(p.undo_plan["predicted"]["before"])
                    if p.undo_plan else ruckus.CREATE_SECURITY)
        p.after.update(security)
        assign.update(security)


def require_restorable(p) -> None:
    if p.platform == "ruckus" and p.op == "delete" and p.profile.table == ruckus.TABLE:
        ruckus.require_restorable(p.snapshot, p.profile, p.entry)


def writes_only(p) -> bool:
    """A passphrase reference is written but never read back, so it is not part of a stored state."""
    return p.platform == "ruckus" and any(p.changes.get(name) is not None for name in ruckus.WRITE_ONLY)


def settle_after(p) -> None:
    if p.platform == "ruckus":
        p.after = ruckus.settle(p.after)


def rendered_changes(p, rendered):
    """The requested changes that the commands write."""
    if p.platform == "ruckus" and p.profile.table in (ruckus.radio.ROAMING_TABLE, ruckus.ruckus_users.TABLE):
        rendered = {name: value for name, value in p.changes.items() if p.before.get(name) != p.after.get(name)}
    return rendered


def renders_from_source(p) -> bool:
    """The commands of a radio table are rendered from the whole state."""
    return p.platform == "ruckus" and p.profile.table in ruckus.radio.TABLES


def inverse_names(p) -> set:
    """The attributes that the inverse returns besides the changed ones."""
    return ruckus.inverse_names(p.before, p.changes) if p.platform == "ruckus" else set()


def clear_passphrase(p, clear) -> None:
    if (p.platform == "ruckus" and p.profile.table == ruckus.TABLE
            and p.restore.get("authentication") == "open" and p.after.get("authentication") == "dot1x"):
        clear.add("passphrase-ref")


def _recreates(p):
    """The undo of a create with a vault reference: its own inverse recreates the object with that reference."""
    return p.undo_plan and p.platform == "ruckus" and p.profile.table in ruckus.management.CREATED_WITH_REFERENCE


def recreates_without(p, missing):
    """The object lacks only the vault reference, which the original operation names."""
    return _recreates(p) and missing == [ruckus.management.CREATED_WITH_REFERENCE[p.profile.table]]


def render_recreation(p, *, canonical_changes, check_create_values) -> bool:
    """The inverse of a delete with the vault reference of the original operation; False leaves it to the role."""
    if _recreates(p):
        reference = ruckus.management.CREATED_WITH_REFERENCE[p.profile.table]
        p.original = next((match[1] for line in p.undo_plan["commands"]
                         if (match := ruckus.management.VAULT_REFERENCE.search(line))), None)
        restoration = canonical_changes(p.profile, {**p.before, reference: p.original})
        check_create_values(p.profile, restoration)
        p.inverse = p.adapter.render_create(p.profile, p.key, restoration)
        return True
    return False
