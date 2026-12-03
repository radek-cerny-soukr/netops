"""The registry of the FortiOS tables added in 1.0.13.

The tables of the 1.0.13 profiles (services, policy objects, IPv6) are no longer if-branches of engine.py,
execute.py, fortios.py and exec_fortios.py. Each group registers its tables in its own flat module (MODULES) as
``TABLES = {table: TableHooks(...)}``; the shared code asks ``hooks(table)`` and treats every registered table the
same way:

- the table kind (``object``, ``singleton`` with key ``-``, ``nested`` below a parent as ``<parent>:<child>``)
  decides how the snapshot, the rest digest, the prediction, the rendering and the readback address it;
- ``excluded`` names attributes Admin never manages (attributes that can hold secrets or key material, out-of-scope
  options); an object read by the plan that carries one is refused by name before any state is built, and a readback
  that shows one is a mismatch (the values never reach a plan, a preview or an inverse);
- apply needs the approved preview's plan_sha256 (``preview_code``), checked once in execute.py for every table here;
- on FortiOS 8.0.1 and later an operation is allowed only when it and its opposite operation are in
  ``rest_verified`` (create needs a verified delete and the reverse) and the REST inverse of both renders within the
  1023-byte body limit; otherwise ``safeguard_no_rest_inverse`` before any write;
- ``impact`` tables take ``endpoint_impact`` naming the key (``-`` for a singleton);
- a profile of a registered table cannot use ``isolated_update``;
- ``changeset_step`` (a required boolean) says whether an operation of the table
  may be a step of a changeset: ``True`` for the tables of 1.0.13, ``False`` for
  the tables whose return is not an ordinary undo (objects with a secret, NTP, trusthost; changeset code
  ``changeset_step_not_returnable``);
- ``secret_attrs`` names the device attributes the table writes only from a vault reference (profile attribute type
  ``secret-ref``); they must equal the ``writes`` of the profile's ``secret-ref`` attributes;
- ``managed_attrs`` names the attributes of the target object the table manages when the object holds more than the
  table manages, such as the trusted-host slots of ``system admin``. A trailing ``*`` denotes a prefix.
  An empty declaration covers the whole object;
- a ``nested`` table may sit below a registered ``singleton`` (``system ntp/ntpserver`` below ``system ntp``, key
  ``-:<id>``): the plan reads the singleton section as the parent, and the table brings its own
  ``entries``, ``render``, ``readback_command`` and ``readback_parse`` hooks, because the generic rendering and
  readback address a parent object by ``edit``.

The registry refuses a table registered twice and a table fortios.py already handles itself. ``vpn ipsec
phase1-interface`` belongs to the registry since 1.0.14; fortios.py only reads it for
the Phase 2 selectors and the tunnels.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from netops_admin.errors import Rejected

# The tables with a vault secret and the firewall user group
MODULES = ("fortios_tab_services", "fortios_tab_policy", "fortios_tab_ipv6", "fortios_tab_vpn", "fortios_tab_wifi",
           "fortios_tab_users", "fortios_tab_snmp", "fortios_tab_ntp", "fortios_tab_admin", "fortios_path_profiles",
           "fortios_tab_webfilter")
KINDS = ("object", "singleton", "nested")
SINGLETON_KEY = "-"
# the undo flag of the prechecks when the configuration outside the object equals the one the original operation was
# planned against (the rest digest of its plan): the undo returns exactly that state, so a check that depends on what
# the device held before the original operation (the DHCP range the server had none before) may rely on it
EXACT_UNDO = "exact"
# The registered FortiOS tables, including profiles awaiting live acceptance.
PLANNED_TABLES = frozenset((
    "system dhcp server", "system dhcp server/ip-range", "system dns", "log syslogd setting",
    "firewall service group", "firewall schedule recurring", "firewall schedule onetime",
    "firewall address6", "firewall addrgrp6", "router static6", "system ntp", "system ntp/ntpserver",
    # Vault-backed attributes and derived objects
    "vpn ipsec phase1-interface", "wireless-controller vap", "user local", "user group", "system snmp user",
    # SD-WAN members, rules and health checks below the system sdwan singleton (fortios_path_profiles)
    "system sdwan", "system sdwan/members", "system sdwan/health-check", "system sdwan/service",
    "wireless-controller wtp", "wireless-controller wtp-profile",
    # E15 (1.0.16): the SNMP agent and the web filter URL entries
    "system snmp sysinfo", "system snmp community", "webfilter urlfilter/entries",
    "system accprofile", "system api-user",
))
PREVIEW_CODES = ("fortios_service_preview_required", "fortios_object_preview_required")
READBACK_CODES = (None, "fortios_service_readback_unreadable")
SCOPE_CODE = "fortios_service_scope"
OPPOSITE = {"create": "delete", "delete": "create", "update": "update"}
REST_GROUPS = ("fwgrp", "sysgrp", "netgrp", "loggrp", "vpngrp", "utmgrp", "wifi", "authgrp", "secfabgrp", "ftviewgrp")


class RegistryError(Exception):
    pass


@dataclass(frozen=True)
class TableHooks:
    """How the shared FortiOS code handles one registered table.

    Hooks (all optional):
    entries(snapshot) -> dict | None: the objects of the table (None = the section is missing/unreadable);
    excluded_check(snapshot, profile, op, key, changes) -> list of excluded attribute names on further objects the
        plan reads (for example every DHCP server on the same interface); runs with the generic check of the target;
    prechecks(snapshot, profile, op, key, before, after, protected, impact, undo) -> list of refusals
        (a Rejected raised by the hook keeps its reason codes);
    predict(tree, plan) -> None: changes the parsed predicted tree in place instead of the generic prediction;
    render(profile, op, key, assign, remove) -> list of CLI lines, instead of the generic rendering;
    readback_command(plan) -> str and readback_parse(text, plan) -> dict | None: the check account read;
    restore(profile, state) -> dict: the values of the create that recreates a deleted object from its stored state
        (the stored state omits measured defaults as show does; the restoration names the ones the
        create needs, for example ip6 ::/0 of an IPv6 prefix), used by the undo request and its validation alike.
    explicit_create: the prechecks of a create see the values the create writes (a measured default named in the
        request included), not the predicted state, which omits defaults as show does.
    omitted_at_defaults: a singleton whose section the whole show omits while every attribute is at its default
        (measured: log syslogd setting on FortiOS 7.6.8); the snapshot reads the missing section as the empty one, the
        prediction drops it again when the plan returns it to the defaults and the digest of the rest leaves an empty
        one out, so the change from the defaults and its undo compare like the whole show.
    """

    table: str
    kind: str = "object"
    rest_path: str | None = None
    rest_key: str | None = None
    rest_permission: str = "fwgrp"
    rest_verified: frozenset = frozenset()
    child_sections: tuple = ()
    entries: object = None
    prechecks: object = None
    impact: bool = False
    predict: object = None
    render: object = None
    readback_command: object = None
    readback_parse: object = None
    policy_attributes: tuple = ()
    excluded: tuple = ()
    excluded_check: object = None
    preview_code: str = "fortios_object_preview_required"
    readback_code: str | None = None  # Service readback failure
    parent: tuple | None = None  # nested: (parent table, child section)
    restore: object = None
    explicit_create: bool = False
    omitted_at_defaults: bool = False
    # Changeset eligibility, required for every table
    changeset_step: bool = field(kw_only=True)
    secret_attrs: tuple = ()
    managed_attrs: tuple = ()


_registry = None


def _fortios_tables() -> frozenset:
    """The tables fortios.py handles itself (1.0.12 and earlier); a group cannot take one over."""
    from netops_admin import fortios, fortios_lease
    return frozenset((
        *fortios.ORIGINAL_NESTED, *fortios.ORIGINAL_REST, *fortios.NETWORK_TABLES, *fortios.ADDRESS_TABLES,
        *fortios.NAT_TABLES, *fortios.SWITCH_PORT_TABLES, fortios.POLICY_TABLE, fortios.SERVICE_TABLE,
        fortios.PHASE2_TABLE, fortios.IPSEC_TUNNEL, fortios.SESSION_TABLE,
        fortios.VIP_GROUP_TABLE, fortios.ISDB_TABLE, fortios_lease.TABLE,
    ))


def validate(hooks: TableHooks, known: frozenset) -> None:
    if not isinstance(hooks, TableHooks):
        raise RegistryError("a registered table needs TableHooks")
    if hooks.table in known:
        raise RegistryError("table %s is handled by fortios.py and cannot be registered" % hooks.table)
    if hooks.kind not in KINDS:
        raise RegistryError("table %s: kind must be one of %s" % (hooks.table, ", ".join(KINDS)))
    if hooks.kind == "nested" and (not isinstance(hooks.parent, tuple) or len(hooks.parent) != 2):
        raise RegistryError("nested table %s needs parent (parent table, child section)" % hooks.table)
    if hooks.kind != "nested" and hooks.parent is not None:
        raise RegistryError("table %s: only a nested table has a parent" % hooks.table)
    if hooks.kind == "singleton" and (hooks.rest_verified or hooks.child_sections):
        raise RegistryError("singleton %s has no REST inverse and no child sections" % hooks.table)
    if not set(hooks.rest_verified) <= set(OPPOSITE):
        raise RegistryError("table %s: rest_verified names an unknown operation" % hooks.table)
    if hooks.rest_verified and not (hooks.rest_path and hooks.rest_key):
        raise RegistryError("table %s: rest_verified needs rest_path and rest_key" % hooks.table)
    if hooks.rest_permission not in REST_GROUPS:
        raise RegistryError("table %s: unknown REST permission group %s" % (hooks.table, hooks.rest_permission))
    if hooks.preview_code not in PREVIEW_CODES or hooks.readback_code not in READBACK_CODES:
        raise RegistryError("table %s: unknown preview or readback reason code" % hooks.table)
    if type(hooks.changeset_step) is not bool:
        raise RegistryError("table %s: changeset_step must be true or false" % hooks.table)
    for label in ("secret_attrs", "managed_attrs"):
        names = getattr(hooks, label)
        if not isinstance(names, tuple) or not all(isinstance(name, str) and name for name in names) \
                or len(set(names)) != len(names):
            raise RegistryError("table %s: %s must be a tuple of distinct attribute names" % (hooks.table, label))
    if hooks.secret_attrs and hooks.changeset_step:
        # an object with a secret is created and removed by its own kinds, never a changeset step
        raise RegistryError("table %s: a table with secret_attrs is not a changeset step" % hooks.table)
    if excluded_names(hooks, hooks.secret_attrs):
        raise RegistryError("table %s: a secret attribute cannot also be excluded" % hooks.table)
    if hooks.managed_attrs and hooks.kind != "object":
        raise RegistryError("table %s: managed_attrs is only for an object table" % hooks.table)


# a nested table below a singleton has no parent object to edit: it brings the hooks the generic code would otherwise
# address by the parent key
SINGLETON_CHILD_HOOKS = ("entries", "render", "readback_command", "readback_parse")


def _check_parents(registry: dict) -> None:
    for table, item in registry.items():
        if item.kind != "nested":
            continue
        parent = registry.get(item.parent[0])
        if parent is None or parent.kind != "singleton":
            continue
        missing = [name for name in SINGLETON_CHILD_HOOKS if getattr(item, name) is None]
        if missing:
            raise RegistryError("nested table %s below the singleton %s needs the hooks %s"
                                % (table, parent.table, ", ".join(missing)))


def build(modules: dict) -> dict:
    """modules: name -> TABLES mapping; returns the validated registry."""
    known = _fortios_tables()
    registry, owners = {}, {}
    for module, tables in modules.items():
        if not isinstance(tables, dict):
            raise RegistryError("module %s: TABLES must be a dict" % module)
        for table, hooks in tables.items():
            validate(hooks, known)
            if hooks.table != table:
                raise RegistryError("module %s: TABLES key %s differs from its hooks table %s"
                                    % (module, table, hooks.table))
            if table in registry:
                raise RegistryError("table %s is registered twice (%s, %s)" % (table, owners[table], module))
            registry[table], owners[table] = hooks, module
    _check_parents(registry)
    return registry


def registry() -> dict:
    global _registry
    if _registry is None:
        from netops_admin import (fortios_path_profiles, fortios_tab_admin, fortios_tab_ipv6, fortios_tab_ntp, fortios_tab_policy,
                                  fortios_tab_services, fortios_tab_snmp, fortios_tab_users, fortios_tab_vpn, fortios_tab_webfilter,
                                  fortios_tab_wifi)
        modules = {"fortios_tab_services": fortios_tab_services, "fortios_tab_policy": fortios_tab_policy,
                   "fortios_tab_ipv6": fortios_tab_ipv6, "fortios_tab_vpn": fortios_tab_vpn,
                   "fortios_tab_wifi": fortios_tab_wifi, "fortios_tab_users": fortios_tab_users,
                   "fortios_tab_snmp": fortios_tab_snmp, "fortios_tab_ntp": fortios_tab_ntp,
                   "fortios_tab_admin": fortios_tab_admin, "fortios_path_profiles": fortios_path_profiles,
                   "fortios_tab_webfilter": fortios_tab_webfilter}
        _registry = build({name: modules[name].TABLES for name in MODULES})
    return _registry


def reset() -> None:
    """Forget the loaded registry (tests that replace the TABLES of a module)."""
    global _registry
    _registry = None


def hooks(table) -> TableHooks | None:
    return registry().get(table) if isinstance(table, str) else None


def all_tables() -> tuple:
    return tuple(sorted(registry()))


def impact_tables() -> tuple:
    return tuple(sorted(table for table, item in registry().items() if item.impact))


def nested_tables() -> dict:
    return {table: item.parent for table, item in registry().items() if item.kind == "nested"}


def secret_attrs(table) -> tuple:
    """The device attributes a registered table writes only from a vault reference (empty for any other table)."""
    item = hooks(table)
    return () if item is None else item.secret_attrs


def changeset_step(table) -> bool | None:
    """True or False for a registered table, None for a table outside the registry (the changeset
    decides those by the profile and the operation kind)."""
    item = hooks(table)
    return None if item is None else item.changeset_step


def _secret_writes(profile) -> tuple:
    return tuple(sorted(attribute.writes for attribute in profile.attributes.values() if attribute.type == "secret-ref"))


def check_secret_profiles(profiles: dict) -> None:
    """Check secret-ref write slots against the owning platform's registry."""
    from netops_admin import cisco_accounts, cisco_port_settings, cisco_snmp_profile, eos_snmp_user, exos_aaa, fortiadc_snmp, junos_aaa

    for (platform, table), profile in profiles.items():
        writes = _secret_writes(profile)
        if platform == "exos":
            declared = tuple(sorted(exos_aaa.SECRET_TABLES.get(table, ())))
            if writes != declared:
                raise RegistryError("profile exos %r: its secret-ref attributes write %s, exos_aaa declares %s"
                                    % (table, ", ".join(writes) or "none", ", ".join(declared) or "none"))
            continue
        if platform in cisco_port_settings.PLATFORMS and table == cisco_snmp_profile.USER:
            if writes != tuple(sorted(cisco_snmp_profile.USER_SLOTS)):
                raise RegistryError("Cisco SNMPv3 users require both secret slots")
            continue
        if (platform, table) == ("fortiadc", fortiadc_snmp.TABLE):
            if writes != tuple(sorted(fortiadc_snmp.SLOTS)):
                raise RegistryError("FortiADC SNMPv3 users require both secret slots")
            continue
        if (platform, table) == ("eos", eos_snmp_user.TABLE):
            if writes != tuple(sorted(eos_snmp_user.SLOTS)):
                raise RegistryError("EOS SNMPv3 users require both secret slots")
            continue
        if cisco_accounts.supports(platform, table):
            slot = cisco_accounts.secret_slot(platform, table, "update")
            if writes != ((slot,) if slot else ()):
                raise RegistryError("local identity profile disagrees with its secret slots")
            continue
        if platform == "junos" and table in junos_aaa.TARGETS:
            if writes != ("secret",):
                raise RegistryError("Junos AAA targets require one secret slot")
            continue
        item = hooks(table) if platform == "fortios" else None
        if item is None:
            if writes:
                raise RegistryError("profile %s %r: a secret-ref attribute needs a registered FortiOS table"
                                    % (platform, table))
            continue
        registered = tuple(sorted(item.secret_attrs))
        if registered != writes:
            raise RegistryError("profile fortios %r: its secret-ref attributes write %s, the table registers %s"
                                % (table, ", ".join(writes) or "none", ", ".join(registered) or "none"))
        overlap = sorted(profile.attributes.keys() & set(writes))
        if overlap:
            raise RegistryError("profile fortios %r: a secret-ref target is also declared: %s"
                                % (table, ", ".join(overlap)))
    for table, item in registry().items():
        if item.secret_attrs and ("fortios", table) not in profiles:
            raise RegistryError("table %s registers secret_attrs without a profile" % table)


def managed_names(item: TableHooks, names) -> frozenset:
    """The attributes of the target the table manages (all of them without managed_attrs)."""
    names = frozenset(names)
    if not item.managed_attrs:
        return names
    return frozenset(name for name in names if any(_matches(name, pattern) for pattern in item.managed_attrs))


def check_profile(profile) -> None:
    """A profile of a registered table never uses isolated_update: the whole state is checked."""
    if profile.platform == "fortios" and hooks(profile.table) is not None and profile.isolated_update:
        raise Rejected(["profile fortios %r uses isolated_update, which the 1.0.13 FortiOS tables do not support"
                        % profile.table])


def explicit_default(attribute) -> bool:
    """An attribute whose measured default is not restored by unset (undo_to_default false) returns to
    its default by an explicit set, in the inverse of a plan and in the undo request alike."""
    return attribute is not None and attribute.default is not None and not attribute.undo_to_default


def _matches(name: str, pattern: str) -> bool:
    return name.startswith(pattern[:-1]) if pattern.endswith("*") else name == pattern


def excluded_names(item: TableHooks, names) -> list:
    return sorted({name for name in names for pattern in item.excluded if _matches(name, pattern)})


def scope_refusal(item: TableHooks, names) -> Rejected:
    return Rejected(["the configuration read by the plan holds attributes Admin does not manage: %s"
                     % ", ".join(names)], reason_codes=[SCOPE_CODE])


def state_names(profile, before, after) -> frozenset:
    """The attributes of a singleton that belong to the plan state; the rest digest leaves out only these."""
    return frozenset(set(before or {}) | set(after or {}) | set(profile.attributes)
                     | set(profile.fixed) | set(profile.volatile))


def webhook_allowed(item: TableHooks, op) -> bool:
    """On FortiOS 8.0.1+: an operation of a registered table only with its opposite operation verified."""
    if item.kind == "singleton" or not item.rest_verified or not (item.rest_path and item.rest_key):
        return False
    if op is None:
        return True
    return op in item.rest_verified and OPPOSITE.get(op) in item.rest_verified


def allowed_operations(item: TableHooks, ops) -> tuple:
    return tuple(op for op in ops if webhook_allowed(item, op))


def _read_nodes(snapshot, item: TableHooks, key: str, entry) -> list:
    """The configuration a plan of the table reads: the target and, for a nested table, its parent object."""
    nodes = [] if entry is None else [entry]
    if item.kind == "nested":
        parent_table, _child = item.parent
        parent_key = key.rpartition(":")[0]
        parents = snapshot.root.section(parent_table)
        registered = hooks(parent_table)
        if registered is not None and registered.kind == "singleton":
            # the parent of a child of a singleton is the singleton section itself (key -:<id>)
            parent = parents if parent_key == SINGLETON_KEY else None
        else:
            parent = None if parents is None else parents.entries.get(parent_key)
        if parent is not None:
            nodes.append(parent)
    return nodes


def plan_scope(snapshot, item: TableHooks, profile, op: str, key: str, entry, changes) -> None:
    """Before any state of the plan is built, refuse every operation (a change of status only included)
    when an object the plan reads carries an excluded attribute; the refusal names the attributes, never a value."""
    names = set()
    for node in _read_nodes(snapshot, item, key, entry):
        names.update(excluded_names(item, [*node.attrs, *node.sub]))
    if item.excluded_check is not None:
        names.update(item.excluded_check(snapshot, profile, op, key, changes) or ())
    if names:
        raise scope_refusal(item, sorted(names))


def observed_scope(item: TableHooks, attributes) -> None:
    """An excluded attribute the check account sees after the write is a mismatch, before normalize."""
    names = excluded_names(item, attributes or {})
    if names:
        raise Rejected(["the check account sees attributes Admin does not manage: %s" % ", ".join(names)],
                       reason_codes=[item.readback_code] if item.readback_code else None)


def plan_prechecks(item: TableHooks, snapshot, profile, op: str, key: str, before, after, protected, impact,
                   undo) -> list:
    """The prechecks of the group (hook) and the policy use of the object (TableHooks.policy_attributes): an object a
    protected firewall policy uses is never changed, one an active policy uses changes only with endpoint_impact."""
    from netops_admin import fortios
    reasons = []
    if item.policy_attributes and op in ("update", "delete"):
        changed = {name for name in set(before or {}) | set(after or {})
                   if (before or {}).get(name) != (after or {}).get(name)} - {"comment", "comments"}
        guarded, active = fortios.policy_use(snapshot, {key}, item.policy_attributes, protected)
        if guarded and (changed or op == "delete"):
            raise Rejected(["%s %s is used by the protected firewall policies %s" % (profile.table, key,
                                                                                  ", ".join(guarded))])
        if active and (changed or op == "delete") and impact is None and not undo:
            raise Rejected(["%s %s is used by the active firewall policies %s: the change alters the traffic they"
                            " match; endpoint_impact naming the object is required"
                            % (profile.table, key, ", ".join(active))],
                           reason_codes=["fortios_policy_impact_required"])
    if item.prechecks is not None:
        reasons.extend(item.prechecks(snapshot, profile, op, key, before, after, protected, impact, undo) or ())
    return reasons
