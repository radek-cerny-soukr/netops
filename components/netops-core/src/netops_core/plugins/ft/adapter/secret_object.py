"""FortiOS object observations and decisions over public reads.

The caller supplies the path-based identity, marks and remaining tag digest
as data alongside the observation.
No operation here opens a session or updates a journal.
"""
from __future__ import annotations

import hashlib
import hmac

from netops_core.api import Rejected, SNAPSHOT_INCOMPLETE, SnapshotRejected
from netops_core.config.policy import policy_digest as _digest
from netops_core.host import AdminHost
from netops_core.plan_state import PLAN_FORMAT
from netops_core.profile_request import SECRET_REMOVE

from ..disclosure import fortios_redact
from ..plan import (digest, fortios, fortios_secrets, fortios_tab_snmp, fortios_tab_users, fortios_tab_vpn,
                    fortios_tab_wifi, fortios_tables, fortios_write_scope, normalize)
from . import exec_fortios, schema_access

CHANGED = "secret_object_changed"
ACTIVE = "secret_object_active"
UNVERIFIED = "secret_readback_unverified"
TARGET_UNREADABLE = "secret_target_read_unreadable"
MANUAL = ("the object can be removed only by hand outside NetOps; the operation record stays as it is")
COMMUNITY = fortios_redact.SNMP_COMMUNITY


def secret_mark(table):
    return "plain" if table == COMMUNITY else "enc"


def create_precheck(table):
    if table == COMMUNITY:
        return "both accounts verify the vaulted community name by its keyed tag"
    return ("the secret is written from the vault on create only; confirmed means that an encrypted"
            " value is set (the value itself is proved only by a live test)")


def confirmed_meaning(table):
    return "keyed-tag-match" if table == COMMUNITY else "encrypted-value-set"


def needs_removal_prechecks(table):
    return table == COMMUNITY


def same_target(plan, table, key, vdom):
    return plan.get("table") == table and plan.get("key") == key and plan.get("vdom") == vdom


def matching_community_tag(snapshot, targeted, key):
    expected = fortios_redact.community_tag(snapshot, key)
    observed = fortios_redact.community_tag(targeted, key)
    if not expected or not observed or not hmac.compare_digest(expected, observed):
        raise Rejected(["the SNMP community name could not be verified"], reason_codes=[UNVERIFIED])


def _modules():
    return (fortios_tab_vpn, fortios_tab_wifi, fortios_tab_users, fortios_tab_snmp)


def derived(table):
    """(table, type) of the object FortiOS derives from an object of ``table`` (the tunnel interface of a gateway, the
    interface of a VAP), or None."""
    for module in _modules():
        if table in module.DERIVED:
            return module.DERIVED[table]
    return None


def _secret_names(plan):
    if plan["table"] == fortios_tab_wifi.VAP:
        state = plan["predicted"]["after" if plan["op"] == "create" else "before"]
        return fortios_tab_wifi.secret_names(state)
    return fortios_tables.secret_attrs(plan["table"])


def _path_marks(marks, path, table):
    return {name: marks.get((path, name)) for name in fortios_tables.secret_attrs(table)}


class Observation:
    """One public read of the write account, judged for one object with a secret (no value of a secret)."""

    def __init__(self, text, plan, *, host: AdminHost):
        self.table, self.key = plan["table"], plan["key"]
        self.secret_names = _secret_names(plan)
        public = (text if isinstance(text, fortios_redact.Public) else
                  fortios_redact.public_text(text, configuration=host.configuration))
        self.public = public
        self.snapshot = fortios.load(public, plan["firmware"], vdom=plan.get("vdom"), requests=host.request)
        self.profile = host.profiles.find_profile("fortios", self.table, plan["firmware"])
        entries = self.snapshot.entries(self.table)
        if entries is None:
            raise SnapshotRejected(["snapshot holds no %s section" % self.table], SNAPSHOT_INCOMPLETE)
        self.entry = entries.get(self.key)
        item = derived(self.table)
        self.derived = None
        if item is not None:
            self.derived = (self.snapshot.entries(item[0]) or {}).get(self.key)
        tags = getattr(public, "_tags", None)
        # a read without the tag key (secret_digest None) proves no identity and no unchanged secret
        self.tags = None if tags is None or getattr(public, "secret_digest", None) is None else dict(tags)
        self.marks = dict(getattr(public, "marks", None) or {})

    def state(self):
        if self.entry is None:
            return None, []
        return normalize._entry_state(self.snapshot, self.profile, self.entry)

    def secret_marks(self, path):
        return _path_marks(self.marks, path, self.table)

    def secret_identity(self):
        """Return a community tag or the inputs for the role's path-based identity."""
        if self.entry is None or self.tags is None:
            return None, None
        return _tag_inputs(self.public, self.tags, self.table, self.key, self.secret_names)

    def rest_secrets(self, kept):
        if self.tags is None:
            return None
        return fortios_redact.secret_digest(kept, self.marks, firmware=getattr(self.public, "firmware", None))

    def derived_identity(self):
        if self.derived is None:
            return None
        return _digest(fortios._shown_attributes(self.derived))

    def rest(self) -> str:
        """The digest of the configuration without the object and its derived interface."""
        snapshot = fortios.load(self.public, self.snapshot.firmware, vdom=self.snapshot.vdom,
                                 requests=self.snapshot.requests)
        snapshot.root = fortios.own_tree(snapshot.root)
        item = derived(self.table)
        # A create or removal owns the object's child sections as well. Ordinary updates keep them in the rest.
        for table in (self.table, item[0]) if item is not None else (self.table,):
            section = snapshot.root.sub.get(table)
            if section is not None:
                section.entries.pop(self.key, None)
        return snapshot.rest_digest(self.table, self.key, community_scope=self.table == COMMUNITY)

    def references(self) -> list:
        """Every attribute of the whole public snapshot (all sections and VDOMs) outside the own edit of the
        object and of its derived interface whose value holds the name of the object (or of its interface) as a
        whole token, also in a list."""
        if self.table == COMMUNITY:
            # The numeric row ID is local to this table and is never the name of an SNMP credential.
            return []
        folded = self.key.casefold()
        own = {(self.table, self.key)}
        item = derived(self.table)
        if item is not None:
            own.add((item[0], self.key))
        found = []
        stack = [self.snapshot.root]
        while stack:
            node = stack.pop()
            if any(node.path[index:index + 2] == pair for pair in own for index in range(len(node.path))):
                continue
            for name, attr in node.attrs.items():
                if any(token.casefold() == folded for token in attr.values):
                    found.append("%s: %s" % (" / ".join(node.path) or "(top)", name))
            stack.extend(node.sub.values())
            stack.extend(node.entries.values())
        return sorted(set(found))


def target_command(plan):
    return exec_fortios.readback_command(plan, fortios_tables.hooks(plan["table"]))


def interface_target(plan):
    item = derived(plan["table"])
    if item is not None:
        return 'show %s "%s"' % (item[0], plan["key"]), item[0], plan["key"]


def target_lines(answer):
    return [raw.strip() for _, raw in fortios.l1_fortios.logical_lines(answer) if raw.strip()]


def _balanced_target_body(lines) -> bool:
    """Check the body of the one outer edit; the snapshot parser is lenient about closing commands."""
    closing = []
    for line in lines:
        if line.startswith("set "):
            continue
        if line.startswith("config "):
            closing.append("end")
        elif line.startswith("edit ") and closing and closing[-1] == "end":
            closing.append("next")
        elif closing and line == closing[-1]:
            closing.pop()
        else:
            return False
    return not closing


def target_status(status, answer):
    missing = status in (0, 1) and schema_access._fortios_missing(answer)
    balanced = status == 0 and not missing and _balanced_target_body(target_lines(answer)[2:-2])
    return missing, balanced


def _target_show(status, answer, table, key, *, missing, balanced, registered=False, requests):
    """Parse only a confirmed absence or a complete, balanced object."""
    try:
        if status in (0, 1) and missing:
            return None, answer
        if status == 0 and balanced:
            lines = target_lines(answer)
            if (len(lines) >= 4 and lines[0] == "config " + table and lines[1].startswith("edit ")
                    and lines[-2:] == ["next", "end"]):
                parser = fortios.shown_registered if registered else fortios.shown_object
                if not fortios._repetitions(answer):
                    attributes = parser(answer, table, key, requests=requests)
                    if attributes is not None:
                        return attributes, answer
    except Exception:
        pass
    raise Rejected(["the targeted FortiOS read did not return a complete object or a confirmed absence"],
                   reason_codes=[TARGET_UNREADABLE]) from None


def read_target(status, answer, plan, *, missing, balanced, requests):
    return _target_show(status, answer, plan["table"], plan["key"], missing=missing, balanced=balanced,
                        registered=True, requests=requests)


def _check_read(attributes, answer, plan, path, *, host: AdminHost, collect_unsupported=False):
    unsupported = []
    if attributes is None:
        state = None
    elif not collect_unsupported:
        state = host.engine.observed_state(plan, attributes)
    else:
        profile = host.profiles.find_profile(plan["platform"], plan["table"], plan["firmware"])
        registered = fortios_tables.hooks(plan["table"])
        unsupported.extend(fortios_tables.excluded_names(registered, attributes))
        state, extra = normalize.normalize(profile, normalize.without_secret_attrs(profile, attributes))
        unsupported.extend(extra)
    marks = dict(getattr(answer, "marks", None) or {})
    secret_marks = _path_marks(marks, path, plan["table"])
    return state, secret_marks, unsupported


def _target_now(attributes, text, plan):
    """Return the verified community tag or the tag inputs for the role's object identity."""
    tags = getattr(text, "_tags", None)
    if attributes is None or tags is None or getattr(text, "secret_digest", None) is None:
        return None, None
    return _tag_inputs(text, tags, plan["table"], plan["key"], _secret_names(plan))


def _tag_inputs(text, tags, table, key, names):
    if table == COMMUNITY:
        return fortios_redact.community_tag(text, key), None
    return None, (tags, names, fortios_tables.secret_attrs(table))


class VaultValueInPlan(Rejected):
    default_code = fortios_secrets.REF_UNUSABLE


def bundle_references(profile, secret_refs):
    attributes = fortios_secrets.references(profile)
    return {name: (entry, attributes[name]) for name, entry in secret_refs.items()}


def _checked_bundle(bundle, plan):
    try:
        bundle.check_public_lines(plan["commands"] + plan["inverse"])
        bundle.check_public_values(value for side in plan["predicted"].values() if side for value in side.values())
    except fortios_secrets.SecretUnusable as exc:
        raise VaultValueInPlan([str(exc)]) from None
    return bundle


def unverified_marks(plan, after, marks, check_marks, check_answer, expected_mark, identity):
    unverified = [name for name in marks if marks[name] != (expected_mark if name in after.secret_names else None)
                  or check_marks.get(name) != (expected_mark if name in after.secret_names else None)]
    if plan["table"] == COMMUNITY:
        check_tag = fortios_redact.community_tag(check_answer, plan["key"])
        expected_tag = plan["secret_tags"]["name"]
        if not (identity and check_tag and hmac.compare_digest(expected_tag, identity)
                and hmac.compare_digest(expected_tag, check_tag)):
            unverified = ["name"]
    return unverified


def tracks_update(record):
    plan = record.get("plan") or {}
    return (record.get("result") == "confirmed" and plan.get("platform") == "fortios"
            and plan.get("op") == "update" and bool(fortios_tables.secret_attrs(plan.get("table"))))


def removal_matches(plan, original, target, state, secret, interface):
    return (target is not None and state == plan["predicted"]["before"]
            and secret == original["identity"].get("secret")
            and (derived(plan["table"]) is None or interface is not None))


def remove_plan(observation, original, stored, request_id, reason, user_request, *,
                secret_identity, marks, rest_secrets, expected_mark, rule, in_use_code, measurement_pin=None):
    """The plan of the removal over a fresh public read (preview, admission and the check right before the delete)."""
    identity = original["identity"]
    versions = identity.get("versions") or []
    expected = versions[-1]["state"] if versions else stored["predicted"]["after"]
    if observation.entry is None:
        raise Rejected(["%s %s no longer exists" % (stored["table"], stored["key"])], reason_codes=[CHANGED])
    state, unsupported = observation.state()
    if (unsupported or state != expected or secret_identity != identity.get("secret")
            or any(mark != (expected_mark if name in observation.secret_names else None)
                   for name, mark in marks.items())
            or observation.derived_identity() != identity.get("interface")):
        raise Rejected(["%s %s is not the object the operation created (another secret or another state);"
                        " %s" % (stored["table"], stored["key"], MANUAL)], reason_codes=[CHANGED])
    if rule is not None and (state or {}).get(rule[0], observation.profile.attributes[rule[0]].default) == rule[1]:
        raise Rejected(["%s %s is active (%s %s)" % (stored["table"], stored["key"], *rule)], reason_codes=[ACTIVE])
    found = observation.references()
    if found:
        raise Rejected(["%s %s or its interface is named elsewhere: %s" % (stored["table"], stored["key"],
                                                                           ", ".join(found[:8]))],
                       reason_codes=[in_use_code])
    profile = observation.profile
    document = {
        "format": PLAN_FORMAT, "safeguard_id": None, "admin_version": stored["admin_version"],
        "platform": "fortios", "firmware": observation.snapshot.firmware,
        "firmware_support": stored.get("firmware_support"), "table": stored["table"], "op": "delete",
        "key": stored["key"], "device": stored["device"], "request_id": request_id,
        "request_sha256": _digest({"undo_of": original["change_id"], "request_id": request_id}),
        "reason_characters": len(reason), "user_request_characters": len(user_request),
        "snapshot_sha256": hashlib.sha256(str(observation.public).encode("utf-8")).hexdigest(),
        "rest_sha256": observation.rest(),
        "prechecks": ["the object keeps the identity of its create (secret tags and state)",
                      "no attribute of the configuration names the object or its interface",
                      "the removal has no inverse: the object and its secret do not return"],
        "commands": fortios.render_delete(profile, stored["key"]),
        "inverse": [], "predicted": {"before": state, "after": None},
        "ignored_attributes": [], "inverse_identity_changes": [], "rollback_evidence": profile.rollback_evidence,
        "plan_sha256": None, "secret_operation": SECRET_REMOVE,
        "secret_identity": _digest({"identity": identity.get("secret"), "interface": identity.get("interface"),
                                    "state": expected}),
        "undo_of": original["change_id"],
        "snapshot_input": fortios_redact.SNAPSHOT_INPUT, "secret_digest": rest_secrets,
    }
    if measurement_pin is not None:
        document["lab_measurement_pin"] = measurement_pin
    if "vdom" in stored:
        document["vdom"] = stored["vdom"]
        document["commands"] = fortios_write_scope.wrap(stored["vdom"], document["commands"])
    document["plan_sha256"] = digest.plan_digest(document)
    return document
