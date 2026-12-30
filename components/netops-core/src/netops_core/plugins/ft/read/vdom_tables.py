"""FortiOS VDOM scoping of normalized table reads and the FortiSwitch configuration projection.

Pure functions moved from the Helper engine. Services of the Helper (output classification, refusal detection, table
parsing, redaction, planned-scope bookkeeping) are passed in as callables; this module holds no state.
"""
from __future__ import annotations

from typing import Any, Callable

from . import fortigate_tables, fortilink_tables, fortios_vdom, fortiswitch_ports


def fortiswitch_configuration_output(profile, query, parameters, text, scoped=None, *, table=None,
                                     cli_refused: Callable[[str, str], bool],
                                     output_status: Callable[[str], str]):
    """The projected configuration text of the FortiOS configuration queries (other queries unchanged).

    `scoped` is the VDOM scope holder of the read: in multi-VDOM the VLAN projection keeps only the VLAN
    interfaces whose own `set vdom` names the session VDOM, decided before the projection drops `set vdom`;
    the holder gets `other_vdom_records`. An unassignable VLAN interface raises VdomRefused.
    """
    if profile != 'fortinet':
        return text
    if query not in (fortiswitch_ports.CONFIG, fortiswitch_ports.VLAN_IDS):
        return text
    # Preserve a refusal/empty/pager classification without returning unrelated configuration.
    state = output_status(text)
    if cli_refused(profile, text) or state == 'permission_denied':
        return 'Command fail. Return code -61\n'
    if state == 'empty':
        return ''
    if state == 'truncated':
        return '--More--\n'
    if state in ('unsupported', 'not_applicable'):
        return 'error: unknown command\n'
    if query == fortiswitch_ports.VLAN_IDS:
        found = scoped.get('scope') if scoped is not None else None
        if fortios_vdom.contextual(found):
            try:
                text, scoped['other_vdom_records'] = fortigate_tables.vdom_configuration_view(
                    text, found['vdom'], fortios_vdom=fortios_vdom)
            except fortios_vdom.VdomRefused as refused:
                raise fortios_vdom.VdomRefused(refused.code, found) from None
            return text
        return fortigate_tables.configuration_view(text)
    if table == 'lag':
        return fortilink_tables.configuration_view(text, parameters['managed_switch'])
    return fortiswitch_ports.configuration_view(query, text, parameters or {})


def membership_commands(profile: str, query: str, table: str | None, enabled_queries) -> tuple[str, ...]:
    """The VDOM membership read joined to a read whose rows name interfaces of any VDOM, if enrolled.

    `table` None: a triage read (its interface rows are assigned by the triage itself).
    `enabled_queries` are the queries enrolled for the target.
    """
    if (profile == 'fortinet' and query in fortios_vdom.MEMBERSHIP_READS
            and (table is None or table in fortios_vdom.MEMBERSHIP_TABLES)
            and fortios_vdom.MEMBERSHIP_QUERY in enabled_queries):
        return (fortios_vdom.MEMBERSHIP_COMMAND,)
    return ()


def vdom_refused_table(profile: str, table: str, query: str, refused: Any, *, parse: Callable[..., dict]) -> dict[str, Any]:
    """A normalized table read refused for its VDOM scope: no records, the code and advice, the scope it saw."""
    result = parse(profile, table, query, '',
                   status='permission_denied' if refused.code in (
                       'vdom_scope_required', 'vdom_not_found', fortios_vdom.VDOM_ADMIN_GLOBAL) else 'unparsed')
    result.update(error_code=refused.code, error=str(refused), **fortios_vdom.label(refused.scope, query))
    result['warnings'].append(refused.code)
    return result


def vdom_scoped_table(enabled_queries, result: dict[str, Any], holder: dict[str, Any], profile: str, table: str,
                      query: str, command: str, cleaned: str, *, parse: Callable[..., dict],
                      cli_refused: Callable[[str, str], bool], redact: Callable[[str], str],
                      check_planned_source: Callable[..., Any], record_planned_scope: Callable[..., Any],
                      source_record: Callable[[str, str, str], dict]) -> dict[str, Any]:
    """Label a FortiOS table with its VDOM scope; in multi-VDOM keep only rows of the session VDOM.

    A multi-VDOM record names the session `vdom` only when its owner is verified: rows of a read whose data is
    limited to the VDOM context (data scope `vdom`); rows of a listing of every VDOM (`all_vdoms`) or of an
    unmeasured scope (`unverified`) only after their interface is assigned from `show system interface`
    (set vdom) read in the same context, or, for the VLAN table, from the `set vdom` of each VLAN entry before
    its projection. Other VDOMs' rows are dropped and counted; rows that cannot be assigned are never labelled:
    the table is refused without rows.
    """
    found = holder.get('scope')
    label = fortios_vdom.label(found, query, holder.get('index'))
    if not fortios_vdom.contextual(found):
        result.update(label)
        return result
    if fortios_vdom.diagnose_refused(command, cleaned):
        result.update(status='permission_denied', ok=False, error_code='permission_denied', reason='diagnose_not_permitted',
                      error=fortios_vdom.ADVICE['diagnose_not_permitted'], records=[])
        result['coverage']['complete'] = False
    elif label['data_scope'] == 'vdom':
        result['records'] = [{**row, 'vdom': found['vdom']} for row in result['records']]
    elif 'other_vdom_records' in holder:
        # The VLAN projection kept only the VLAN interfaces whose own `set vdom` names this VDOM.
        result['records'] = [{**row, 'vdom': found['vdom']} for row in result['records']]
        result['other_vdom_records'] = holder['other_vdom_records']
        label['data_scope'] = 'vdom'
    elif table in fortios_vdom.MEMBERSHIP_TABLES and label['data_scope'] in fortios_vdom.OWNER_SCOPES \
            and result['status'] in ('ok', 'empty'):
        try:
            extras = holder.get('extras') or ()
            if not extras:
                raise fortios_vdom.VdomRefused('vdom_membership_unverified', found)
            text = redact(extras[0])
            if cli_refused(profile, text):
                raise fortios_vdom.VdomRefused('vdom_membership_unverified', found)
            owners = fortios_vdom.memberships(text)
            result['records'], other = fortios_vdom.assign(
                result['records'], fortios_vdom.MEMBERSHIP_TABLES[table], owners, found['vdom'])
        except fortios_vdom.VdomRefused as refused:
            failed = vdom_refused_table(profile, table, query, refused, parse=parse)
            failed.update(label, sources=result['sources'] + failed['sources'])
            if not (holder.get('extras') or ()) and fortios_vdom.MEMBERSHIP_QUERY not in enabled_queries:
                failed['warnings'].append(fortios_vdom.MEMBERSHIP_QUERY + '_join_not_enabled')
            return failed
        projection = ''.join('%s %s\n' % (name, owner) for name, owner in sorted(owners.items()))
        check_planned_source(profile, fortios_vdom.MEMBERSHIP_QUERY, {})
        record_planned_scope(profile, fortios_vdom.MEMBERSHIP_QUERY, {},
                             {**label, "data_scope": "all_vdoms", "projection": "interface_membership"})
        result['sources'].append(source_record(fortios_vdom.MEMBERSHIP_QUERY, projection, 'ok'))
        result['other_vdom_records'] = other
        result['coverage']['parsed_records'] = len(result['records'])
        if not result['records'] and result['status'] == 'ok':
            result['status'] = 'empty'
        label['data_scope'] = 'vdom'
    elif result['status'] in ('ok', 'empty'):
        # Rows whose VDOM owner cannot be verified are never presented as rows of the session VDOM.
        failed = vdom_refused_table(profile, table, query,
                                    fortios_vdom.VdomRefused('vdom_membership_unverified', found), parse=parse)
        failed.update(label, sources=result['sources'] + failed['sources'])
        return failed
    else:
        result['records'] = []
    result.update(label)
    return result


def scoped_read(auth, result, holder, profile, table, query, command, cleaned, *, scoped, **services):
    """Use only the permissions and the scope captured for this table read."""
    return scoped(enabled_queries=auth.enabled_queries, result=result, holder=holder, profile=profile,
                  table=table, query=query, command=command, cleaned=cleaned, **services)
