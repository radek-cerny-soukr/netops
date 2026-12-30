"""Bounded endpoint correlation. Device facts never expand the enrolled scope."""
from __future__ import annotations

import re
import ipaddress
import time
import threading
from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor

from netops_core import registry
from netops_core.api import Family
from netops_core.read import locate as correlation
from netops_core.firmware_warnings import firmware_context

from .audit import AuditPersistenceError
from . import plugin_host, port_vlan
from .normalization import normalize_mac, normalize_port, response_envelope, source_record

MAX_TARGETS = 64
MAX_PARALLEL = 8
MAX_READS = 40
MAX_SECONDS = 59.5


# Readers are chosen by the inventory device type, never by the SSH profile:
# ARP/ND caches come from router/firewall targets, MAC tables from switch targets
# and FortiLink-managed switch tables from firewall targets. Linux uses its
# catalogue equivalents (its module names them) with the same declared types. A target also needs
# the matching query in enabled_queries.
L3_TYPES = ('router', 'firewall')
# Profiles with dedicated layer names use the existing registry mapping.
# The shared location layer supplies the remaining profile selection and
# the services bound to the current read.
_PLUGIN_STEPS = {'exos': 'read.locate_exos', 'linux': 'read.locate_linux', 'ruckus_unleashed': 'read.locate_ruckus'}


class LimitReached(Exception):
    pass


def __getattr__(name):
    if name == "ARP_LISTS_OWN":
        return registry.layer(Family.CISCO, "read.hwifi").locate__ARP_LISTS_OWN
    raise AttributeError(name)


def family(platform):
    """The steps of the family that serves a catalogue profile; None without steps of its own."""
    if platform in _PLUGIN_STEPS:
        return plugin_host.family_layer(platform, _PLUGIN_STEPS[platform])
    rules = plugin_host.family_layer("fortinet", "read.locate")
    if rules.serves_location(platform):
        return _LocationBindings(rules)
    return None


class _LocationBindings:
    """Bind the engine's existing hooks to individual services for the shared location layer."""

    def __init__(self, rules):
        self.rules = rules
        self.endpoint_target = rules.endpoint_target
        self.managed_switch_reader = rules.managed_switch_reader

    def name_reads(self, auth, name):
        return self.rules.enrolled_name_reads(auth, fortinet)

    def resolve_name(self, evidence, leases):
        return self.rules.resolve_binding(evidence, leases, fortinet)

    def verify_lease(self, evidence, mac):
        return self.rules.verify_binding(evidence, mac, fortinet)

    def connection_reader(self, engine, auth, connections):
        return self.rules.connection_reader(auth, connections, plugin_host.capability, engine._reader_services)

    def firmware(self, engine, profile, status):
        return self.rules.firmware(status, engine._planned_ft)

    def read_scope(self, engine, auth, profile, query, table, status):
        readers = plugin_host.locate_readers(auth, profile, {}, engine._planned_ft)
        return self.rules.read_scope(readers, auth.read_inventory, query, table, status)

    def context_read(self, engine, auth, profile, command, holder):
        readers = plugin_host.locate_readers(auth, profile, holder, engine._planned_ft)
        return self.rules.context_read(readers, command, plugin_host.capability)

    def port_vlan(self, auth, parameters, read):
        return self.rules.port_vlan(auth, parameters, read, plugin_host.plugin_call)

    def raw_text(self, engine, output, command):
        return self.rules.raw_text(output, command, engine._planned_ft)

    def cleaned_text(self, engine, profile, query, parameters, cleaned, holder, table):
        return engine._fortiswitch_configuration_output(profile, query, parameters, cleaned, holder, table=table)

    def scoped_table(self, engine, auth, result, holder, profile, table, query, command, cleaned):
        return engine._vdom_scoped_table(auth, result, holder, profile, table, query, command, cleaned)

    def refusals(self):
        return self.rules.refusals(plugin_host.capability)

    def refused_table(self, engine, profile, table, query, refused):
        return engine._vdom_refused_table(profile, table, query, refused)


def family_of(target):
    return family(profile_of(target))


def l3_queries(target):
    """ARP/ND catalogue queries this target may serve as an L3 reader."""
    if not set(L3_TYPES) & set(target.device_types):
        return ()
    queries = getattr(family_of(target), 'L3_QUERIES', ('arp_table', 'ipv6_neighbors'))
    return tuple(q for q in queries if q in target.enabled_queries)


def mac_reader(target):
    query = getattr(family_of(target), 'MAC_QUERY', 'mac_table')
    return 'switch' in target.device_types and query in target.enabled_queries


def profile_of(target):
    """Catalogue profile of an auth context or an inventory section ('fortios' and 'fortinet' are one)."""
    from .inventory import catalog_platform
    return catalog_platform(target.ssh_platform)


def fortinet(operation, **request):
    return plugin_host.plugin_call('locate.' + operation, 'fortinet', request)


def managed_switch_reader(target):
    steps = family_of(target)
    return hasattr(steps, 'managed_switch_reader') and steps.managed_switch_reader(target)


def _section(target):
    """Only policy fields, never a credential, may cross the plugin boundary."""
    return SimpleNamespace(alias=target.alias, ssh_platform=profile_of(target), device_types=target.device_types,
                           enabled_queries=target.enabled_queries, read_inventory=target.read_inventory)


def is_reader(target):
    return bool(l3_queries(target)) or mac_reader(target) or managed_switch_reader(target)


def ruckus_reader(target):
    steps = family_of(target)
    return hasattr(steps, 'ruckus_reader') and steps.ruckus_reader(target)


def own_controller(target):
    """A target that is itself an access point: its address in an LLDP neighbour is not a switch."""
    return getattr(family_of(target), 'CONTROLLER_IS_AP', False)


def endpoint_target(target):
    """A profile without a common identity serves the endpoint location only when its family says so."""
    steps = family(target.ssh_platform)
    return hasattr(steps, 'endpoint_target') and steps.endpoint_target(target)


_HOST_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def selector(value):
    """Parse a literal or a DNS-style hostname without resolving it."""
    if not isinstance(value, str):
        raise ValueError('endpoint must be an IP, MAC or hostname')
    from . import tables
    try:
        return tables.literal(value)
    except ValueError:
        name = value.lower().removesuffix('.')
        if (len(name) <= 253 and re.search(r'[a-z]', name)
                and all(_HOST_LABEL.fullmatch(label) for label in name.split('.'))):
            return 'hostname', name
        raise ValueError('endpoint must be an IP, MAC or hostname') from None


def name_reads(auth, name):
    """Hostname inputs are used in a device command only as explicitly enrolled DNS names."""
    steps = family_of(auth)
    if hasattr(steps, 'name_reads'):
        yield from steps.name_reads(auth, name)


_DNS_ROW = re.compile(r'Host (name|IPv4 Address|IPv6 Address)\s*:\s*(\S+)')
NAME_TABLES = ('dhcp_lease', 'device_name', 'dns')


def _dns_rows(text, name):
    rows, unknown, host_seen = [], 0, False
    for raw in text.splitlines():
        if not raw.strip():
            continue
        match = _DNS_ROW.fullmatch(raw.strip())
        if not match:
            unknown += 1
            continue
        field, value = match.groups()
        if field == 'name':
            host_seen = not host_seen and value.lower().removesuffix('.') == name
            if not host_seen:
                unknown += 1
            continue
        try:
            cls = ipaddress.IPv4Address if field == 'IPv4 Address' else ipaddress.IPv6Address
            rows.append({'ip': str(cls(value))})
        except ValueError:
            unknown += 1
    return rows, unknown + (not host_seen or not rows)


def parse_name_read(profile, table, query, text, state, parameters):
    """Project only the address/name binding and its capture status."""
    records, unknown = [], 0
    if state in ('ok', 'empty'):
        if table == 'dns':
            records, unknown = _dns_rows(text, parameters['name'])
        else:
            records, unknown = fortinet('parse_name_read', table=table, text=text, parameters=parameters,
                                        normalize_mac=normalize_mac)
        state = 'unparsed' if unknown else 'ok' if records else 'empty'
    result = response_envelope(profile, state, [source_record(query, text, state)])
    result.update(ok=state in ('ok', 'empty'), table=table, records=records,
                  coverage={'complete': state in ('ok', 'empty'), 'parsed_records': len(records),
                            'unparsed_lines': unknown, 'missing_fields': []})
    return result


def _source_warnings(answer):
    return list(answer.get('warnings', ()))


def resolve_name(auths, name, budget, read, progress):
    """Resolve a name from enrolled reads and require a lease and current IP/MAC evidence."""
    aliases = [a.alias for a in auths]
    budget.max_reads = MAX_READS if len(auths) <= 8 else 8 * len(auths)
    evidence, vantage, missing = [], [], []
    result = {'ok': True, 'endpoint': {'hostname': name}, 'verdict': 'incomplete',
              'findings': [], 'own_interfaces': [], 'neighbors_l3': [], 'missing': missing, 'vantage': vantage,
              'resolution': {'evidence': evidence, 'ip': None, 'mac': None},
              'coverage': {'complete': False, 'requested_targets': aliases, 'completed_targets': [],
                           'unfinished_targets': aliases},
              'limits': {'targets': MAX_TARGETS, 'reads': budget.max_reads, 'seconds': MAX_SECONDS,
                         'parallel': MAX_PARALLEL,
                         'target_reads': {a.alias: a.locate_read_limit for a in auths}}}

    def emit(reads):
        result.update(reads=reads, elapsed_seconds=round(budget.now() - budget.started, 3))
        progress(result)

    budget.on_read = emit

    def miss(target, table, reason, **details):
        missing.append({'vantage': target, 'table': table, 'reason': reason, **details})

    def capture(auth, table, query=None, parameters=None, ip=None):
        try:
            answer = read(auth, table, query, parameters, ip)
        except LimitReached as exc:
            miss(auth.alias, 'budget', str(exc))
            return []
        except AuditPersistenceError:
            raise
        except Exception:
            miss(auth.alias, table, 'read_failed')
            return []
        status = answer['status']
        coverage = answer['coverage']
        item = {'target': auth.alias, 'table': table, 'status': status, 'sources': answer['sources'],
                'captured_at': answer['captured_at'], 'coverage': coverage, 'profile': auth.ssh_platform,
                'device_types': list(auth.device_types), 'warnings': _source_warnings(answer),
                **{k: answer[k] for k in ('vdom_mode', 'vdom', 'data_scope', 'firmware_support') if k in answer}}
        if parameters and 'interface' in parameters:
            item['interface'] = parameters['interface']
        vantage.append(item)
        # ARP tables may omit VLAN/state fields without omitting an IP/MAC binding.
        refusal = 'refusal_like_line_in_data'
        partial = refusal in coverage.get('warnings', ()) or refusal in item['warnings']
        if status not in ('ok', 'empty') or partial or (table != 'neighbor_l3' and not coverage['complete']):
            reason = status if status not in ('ok', 'empty') else 'incomplete'
            miss(auth.alias, table, reason, **{'error_code': answer['error_code']} if 'error_code' in answer else {})
            return []
        return [{**row, 'target': auth.alias, 'table': table,
                 **({'interface': item['interface']} if 'interface' in item else {})}
                for row in answer['records']]

    def matches(row):
        label = (row.get('hostname') or '').lower().removesuffix('.')
        return label == name or ('.' not in name and label.split('.')[0] == name)

    leases = []
    for auth in auths:
        for table, query, parameters in name_reads(auth, name):
            rows = capture(auth, table, query, parameters)
            if table == 'dhcp_lease':
                leases.extend(rows)
            evidence.extend(row for row in rows if table == 'dns' or matches(row))
    resolver = next((steps for steps in map(family_of, auths) if hasattr(steps, 'resolve_name')), None)
    resolved = (resolver or correlation).resolve_name(evidence, leases)
    if resolved is None:
        miss(None, 'hostname', 'read_failed')
        emit(budget.reads)
        return result
    expanded, binding, reason = resolved
    evidence[:] = expanded
    if reason == 'conflicting_address_bindings':
        result['verdict'] = 'ambiguous'
        miss(None, 'hostname', reason)
    elif reason:
        miss(None, 'dhcp_lease', reason)
    else:
        ip, mac = binding
        for auth in auths:
            if not {'arp_table', 'neighbors'}.intersection(l3_queries(auth)):
                continue
            evidence.extend(row for row in capture(auth, 'neighbor_l3', ip=ip)
                            if row.get('ip') == ip and row.get('mac'))
        reason = (resolver or correlation).verify_lease(evidence, mac)
        if reason:
            if reason == 'lease_arp_mismatch':
                result['verdict'] = 'ambiguous'
            miss(None, 'neighbor_l3', reason)
        else:
            result['resolution'].update(ip=ip, mac=mac)
    unfinished = [alias for alias in aliases if any(item['vantage'] == alias for item in missing)]
    result['coverage'].update(completed_targets=[a for a in aliases if a not in unfinished], unfinished_targets=unfinished)
    emit(budget.reads)
    return result


def c9800_reader(target):
    return registry.layer(Family.CISCO, "read.hwifi").locate__c9800_reader(target)


class Budget:
    def __init__(self, now=time.monotonic):
        self.now, self.started, self.reads = now, now(), 0
        self.on_read = lambda reads: None
        self.lock = threading.RLock()
        self.stopped = threading.Event()
        self.lanes = threading.BoundedSemaphore(MAX_PARALLEL)
        self.max_reads = MAX_READS
        self.deadline = self.started + MAX_SECONDS

    def remaining(self):
        if self.stopped.is_set():
            raise LimitReached('cancelled')
        left = self.deadline - self.now()
        if left <= 0:
            raise LimitReached('timeout')
        return left

    def take(self):
        with self.lock:
            self.remaining()
            if self.reads >= self.max_reads:
                raise LimitReached('read_limit')
            self.reads += 1
            self.on_read(self.reads)


def physical(value):
    try:
        return normalize_port(value)['physical']
    except ValueError:
        return value


def aggregate(value):
    try:
        return normalize_port(value)['aggregate']
    except ValueError:
        return False


def _peer_addresses(neighbor):
    return neighbor.get('management_ips') or (neighbor.get('management_ip'),)


def peer_kind(neighbor, aliases, hosts=frozenset()):
    from . import tables
    return correlation.peer_kind(neighbor, aliases, hosts, addresses=_peer_addresses(neighbor), tables=tables,
                                 ap_name=plugin_host.family_layer("fortinet", "read.locate").ap_name)


def system_name(value):
    """An LLDP system name or host name compared without case and without a domain."""
    name = (value or '').strip().lower()
    try:
        return str(ipaddress.ip_address(name))
    except ValueError:
        return name.split('.')[0] or None


def is_switch_neighbor(neighbor, aliases, hosts=frozenset()):
    return peer_kind(neighbor, aliases, hosts) == 'switch'


def is_switch_peer_port(peers, aliases, hosts=frozenset()):
    """A port with an LLDP switch neighbour is transit: no further read can make it an edge."""
    return any(is_switch_neighbor(n, aliases, hosts) for n in peers)


def run(auths, endpoint, read, budget=None, progress=lambda result: None, identify=None, *, port_vlan_id=None,
        ap_backhaul=False, client_mac=None):
    """`identify(auth)` answers the host names of an enrolled target from its identity reads (or nothing)."""
    from . import tables
    kind, value = tables.literal(endpoint)
    if not 1 <= len(auths) <= MAX_TARGETS or len({a.alias for a in auths}) != len(auths):
        raise ValueError(f'locate_endpoint requires 1 to {MAX_TARGETS} distinct enrolled targets')
    budget = budget or Budget()
    # Retain the existing small-scope cap, scale the shared cap for larger inventories.
    budget.max_reads = MAX_READS if len(auths) <= 8 else 8 * len(auths)
    state_lock = threading.RLock()
    emit = progress
    def progress(result):
        with state_lock:
            emit(result)
    result = {'ok': True, 'endpoint': {kind: value}, 'verdict': 'incomplete',
              'findings': [], 'missing': [], 'vantage': [], 'reads': 0,
              'coverage': {'complete': False, 'requested_targets': [a.alias for a in auths],
                           'completed_targets': [], 'unfinished_targets': [a.alias for a in auths]},
              'limits': {'targets': MAX_TARGETS, 'reads': budget.max_reads, 'seconds': MAX_SECONDS, 'parallel': MAX_PARALLEL,
                         'target_reads': {a.alias: a.locate_read_limit for a in auths if hasattr(a, 'locate_read_limit')}}}
    def count_read(reads):
        result['reads'] = reads
        progress(result)
    budget.on_read = count_read
    macs = {value} if kind == 'mac' else set()
    # wireless path: an enrolled controller that is itself an AP; its address in an LLDP neighbour is not a switch.
    aliases = {a.alias for a in auths if not own_controller(a)}
    hosts = {a.host for a in auths if not own_controller(a)}
    host_names = {}
    identity_locks = {a.alias: threading.Lock() for a in auths}
    observations = []
    own_interfaces = []
    result['own_interfaces'] = own_interfaces
    arp_complete = set()
    unavailable = set()
    # IPv4 addresses sought in interface address tables: the IP itself, or for a MAC the
    # addresses that enrolled ARP caches resolve to it.
    owned_addresses = set()

    def own(target, interface, ip, mac, source):
        item = {'target': target, 'interface': interface, 'ip': ip, 'mac': mac, 'source': source}
        if item not in own_interfaces:
            own_interfaces.append(item)

    def observe_ownership(auth, table, rows):
        for row in rows:
            interface = row.get('interface') if table != 'interface' else row.get('name')
            if table == 'ip_interface':
                if interface and row.get('ip') in owned_addresses:
                    own(auth.alias, interface, row['ip'],
                        value if kind == 'mac' else next(iter(macs)) if len(macs) == 1 else None, table)
                continue
            if (not interface or row.get(kind) != value
                    or table == 'neighbor_l3' and row.get('type') not in ('local', 'interface')):
                continue
            own(auth.alias, interface, row.get('ip'), row.get('mac'), table)

    def may_own(auth):
        """An interface address read can still name this target as the owner."""
        from . import ip_interfaces
        query = ip_interfaces.QUERIES.get(profile_of(auth))
        if auth.alias in unavailable or not is_reader(auth) or query not in auth.enabled_queries:
            return False
        return auth.alias not in arp_complete or (
            registry.layer(Family.CISCO, "read.hwifi").locate__run__may_own(auth)
            and all(o['vantage'] != auth.alias for o in observations))

    def enrolled_peer(neighbor, reader):
        """Match a different enrolled target by alias, enrolled address or verified host name."""
        name = system_name(neighbor.get('neighbor'))
        for other in auths:
            if other.alias == reader.alias or (own_controller(other) or
                                               registry.layer(Family.CISCO, "read.hwifi").locate__run__enrolled_peer(other)):
                continue
            if (name and name in (system_name(other.alias), system_name(other.host))
                    or other.host in _peer_addresses(neighbor)
                    or neighbor.get('neighbor') == other.host):
                return True
            if identify is None or not name:
                continue
            with identity_locks[other.alias]:
                if other.alias not in host_names:
                    names = {system_name(n) for n in identify(other)} - {None}
                    if names:
                        host_names[other.alias] = names
            if name in host_names.get(other.alias, ()):
                return True
        return False

    def miss(target, table, reason, port=None, error_code=None, error=None):
        item = {'vantage': target, 'table': table, 'reason': reason}
        if port is not None:
            item['port'] = port
        if error_code is not None:
            item['error_code'] = error_code
            if error is not None:
                item['error'] = error
        if item not in result['missing']:
            result['missing'].append(item)

    def capture(auth, table, query=None, parameters=None, vantage=None, ip=None):
        vantage = vantage or auth.alias
        try:
            budget.remaining()
            if auth.alias in unavailable:
                return [], False
            found = read(auth, table, query, parameters, ip)
        except LimitReached as exc:
            with state_lock:
                miss(vantage, 'budget', str(exc))
            return [], False
        except AuditPersistenceError:
            raise
        except Exception:
            miss(vantage, table, 'read_failed')
            return [], False
        with state_lock:
            state = found['status']
            if state in ('transport_error', 'timeout'):
                unavailable.add(auth.alias)
            result['vantage'].append({'target': vantage, 'profile': auth.ssh_platform, 'device_types': list(auth.device_types), 'table': table,
                                      'status': state, 'captured_at': found['captured_at'], 'sources': found['sources'],
                                      'coverage': found['coverage'], 'warnings': _source_warnings(found),
                                      # FortiOS VDOM scope of this read (absent when the device names none).
                                      **{key: found[key] for key in ('vdom_mode', 'vdom', 'data_scope', 'firmware_support')
                                         if key in found}})
            result['reads'] = budget.reads
            warning = 'refusal_like_line_in_data'
            refusal_data = warning in found['coverage'].get('warnings', ()) or warning in found.get('warnings', ())
            # Catalogue field gaps do not imply a failed or partial capture.
            complete = state in ('ok', 'empty') and not refusal_data
            if state not in ('ok', 'empty'):
                miss(vantage, table, state, error_code=found.get('error_code'), error=found.get('error'))
            if refusal_data:
                miss(vantage, table, warning)
            if complete and vantage == auth.alias and table in ('neighbor_l3', 'ip_interface', 'interface'):
                observe_ownership(auth, table, found['records'])
            progress(result)
            if budget.now() >= budget.deadline:
                miss(vantage, 'budget', 'timeout')
            return found['records'], complete

    def parallel(items, operation, workers=MAX_PARALLEL):
        def work(item):
            auth = item[0] if isinstance(item, tuple) else item
            try:
                operation(item)
            except LimitReached as exc:
                with state_lock:
                    miss(auth.alias, 'budget', str(exc))
            except AuditPersistenceError:
                budget.stopped.set()
                raise
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix='locate') as pool:
            # Read every future, including audit errors, before returning to correlation.
            futures = [pool.submit(firmware_context().run, work, item) for item in items]
            for future in futures:
                future.result()

    l3_background = ThreadPoolExecutor(max_workers=1, thread_name_prefix='locate-l3')
    mac_ready = threading.Event()
    trunk_ambiguous = False
    try:
        # Start with ARP/ND only for an IP, in its own address family.
        l3_auths = []
        for auth in auths:
            # Untyped wireless controllers participate through locate_wifi.
            if (not is_reader(auth) and auth.enabled_queries and not auth.device_types
                    and not own_controller(auth)
                    and registry.layer(Family.CISCO, "read.hwifi").locate__run(auth)):
                miss(auth.alias, 'device_type', 'device_type_not_declared')
            query = getattr(family_of(auth), 'L3_QUERY', None) or ('ipv6_neighbors' if ':' in value else 'arp_table')
            if kind == 'ip' and query in l3_queries(auth):
                l3_auths.append(auth)
        l3_count = len(l3_auths)
        def read_l3(auth):
            rows, complete = capture(auth, 'neighbor_l3', ip=value)
            with state_lock:
                if complete:
                    arp_complete.add(auth.alias)
                for row in rows:
                    if row.get(kind) == value:
                        observations.append({'vantage': auth.alias, **row})
                        if row.get('mac'):
                            macs.add(row['mac'])
                if macs:
                    mac_ready.set()
        # An unrelated slow ARP reader must not hold up a MAC already resolved
        # by another target. The shared transport semaphore caps both phases together.
        l3_future = l3_background.submit(firmware_context().run, parallel, l3_auths, read_l3)
        l3_future.add_done_callback(lambda future: mac_ready.set())
        mac_ready.wait()
        if not l3_count and kind == 'ip':
            miss(None, 'neighbor_l3', 'no_enrolled_l3_reader')
        if kind == 'ip' and not macs:
            miss(None, 'neighbor_l3', 'mac_not_observed')
        result['neighbors_l3'] = observations
        # Each device follows its MAC table with auxiliary reads only where the MAC was seen,
        # so a switch without the MAC (a branch away from the endpoint) costs one read.
        switch_count, target_count = 0, len(auths)
        mac_scopes, deferred, captures = [], [], []
        detail_captures = {}
        def detail_capture(auth, table, query=None, parameters=None, vantage=None):
            key = (vantage or auth.alias, table)
            if key not in detail_captures:
                detail_captures[key] = capture(auth, table, query, parameters, vantage)
            return detail_captures[key]
        for auth in auths:
            scopes = [(None, auth.alias)] if mac_reader(auth) else []
            if managed_switch_reader(auth):
                managed, limited = fortinet('managed_scopes', auth=_section(auth),
                                             remaining=MAX_TARGETS - target_count)
                target_count += len(managed)
                scopes.extend(managed)
                if limited:
                    miss(auth.alias, 'mac_entry', 'target_limit')
            for serial, vantage in scopes:
                switch_count += 1
                if not macs:
                    continue
                mac_scopes.append((auth, serial, vantage))
        managed_tables = fortinet('TABLES') if any(serial for _, serial, _ in mac_scopes) else {}
        def read_mac(scope):
            auth, serial, vantage = scope
            query = managed_tables['mac_entry'] if serial else None
            parameters = {'managed_switch': serial} if serial else None
            rows, mac_complete = capture(auth, 'mac_entry', query, parameters, vantage)
            with state_lock:
                searched = set(macs)
                captures.append((*scope, rows, mac_complete, searched))
            matches = [row for row in rows if row['mac'] in searched]
            if matches:
                read_details((auth, serial, vantage, parameters, matches, mac_complete))
        def read_details(item):
            auth, serial, vantage, parameters, matches, mac_complete = item[:6]
            if serial:
                owned, matches, ports = fortinet('managed_matches', matches=matches, complete=mac_complete)
                for row in owned:
                    own(vantage, row['port'], None, row['mac'], 'mac_entry')
                if mac_complete and not matches:
                    progress(result)
                    return
            else:
                ports = matches
            lldp, lldp_complete = [], True
            if len(item) == 8:
                lldp, lldp_complete = item[6:]
            elif ports:
                lldp_query = managed_tables['lldp_neighbor'] if serial else None
                lldp, lldp_complete = detail_capture(auth, 'lldp_neighbor', lldp_query, parameters, vantage)
            peers_of = {}
            for row in matches:
                local = physical(row['port'])
                peers_of[local] = [n for n in lldp if physical(n['local_port'] or '') == local]
                for n in peers_of[local]:
                    if peer_kind(n, aliases, hosts) == 'unknown' and enrolled_peer(n, auth):
                        aliases.add(n['neighbor'])      # from now on named like an enrolled target
            if len(item) == 6 and any(peer_kind(n, aliases, hosts) == 'unknown'
                                      for peers in peers_of.values() for n in peers):
                # Another target's identity can still be queued. Correlate again after
                # all primary reads, reusing this LLDP capture without extra SSH.
                deferred.append((*item, lldp, lldp_complete))
                return
            # A port with an LLDP switch neighbour is transit whatever its interface,
            # VLAN membership or LAG says; port reads serve only edge candidates.
            candidates = any(not is_switch_peer_port(peers_of[physical(row['port'])], aliases, hosts) for row in ports)
            vlan_rows, interfaces = [], []
            memberships, memberships_complete = [], False
            def managed_detail(table):
                query, reason = fortinet('managed_detail', table=table, enabled_queries=auth.enabled_queries)
                if reason:
                    miss(vantage, table, reason)
                    return [], False
                return detail_capture(auth, table, query, parameters, vantage)

            if serial and candidates:
                interfaces, _ = managed_detail('interface')
            if not serial and candidates:
                interfaces, _ = detail_capture(auth, 'interface')
                if port_vlan.BINDINGS.get(profile_of(auth)) in auth.enabled_queries:
                    memberships, memberships_complete = detail_capture(auth, 'port_vlan')
            # The VLAN table only names a tag the MAC table printed as a VLAN name (Junos ELS).
            if not serial and any(row['vlan_id'] is None and row.get('vlan_name') for row in matches):
                vlan_rows, _ = detail_capture(auth, 'vlan')
            # A family whose FDB does not show an aggregate by name reads its aggregated ports.
            lag_ports, lag_complete = set(), True
            steps = family_of(auth)
            if not serial and candidates and hasattr(steps, 'lag_ports'):
                lag_ports, lag_complete = steps.lag_ports(auth, detail_capture, physical)
            judged = []
            for row in matches:
                local = physical(row['port'])
                peers = peers_of[local]
                interface = next((r for r in interfaces if physical(r['name'] or '') == local), {})
                vlan_id = row['vlan_id']
                if vlan_id is None and row.get('vlan_name'):
                    ids = {r['vlan_id'] for r in vlan_rows if r['name'] == row['vlan_name']}
                    if len(ids) == 1:
                        vlan_id = ids.pop()
                kinds = [peer_kind(n, aliases, hosts) for n in peers]
                behind = 'ap' if 'ap' in kinds else 'phone' if 'phone' in kinds else None
                # A phone or access point with clients behind it is the edge as far as this
                # switch can see; a multi-VLAN port is then expected and says nothing.
                uplink = ('switch' in kinds or local in lag_ports or (behind is None and (
                    row.get('type') == 'trunk' or aggregate(row['port']) or interface.get('trunk') is True
                    or any(word in (interface.get('description') or '').lower()
                           for word in ('uplink', 'peer-link', 'peer_link', 'isl', 'icl')))))
                # Unknown LLDP capabilities on an advertised neighbor cannot
                # establish that it is an endpoint. No neighbor is normal.
                unknown_peer = 'unknown' in kinds
                # A client's MAC may be learned on an AP port. Only a match to the AP's
                # own advertised address or a controller-proven AP backhaul establishes an edge.
                through_ap = behind == 'ap' and not ap_backhaul and not any(
                    peer_kind(peer, aliases, hosts) == 'ap' and (
                        row['mac'] == (peer.get('neighbor_port') or '').lower()
                        or kind == 'ip' and value in _peer_addresses(peer))
                    for peer in peers)
                edge = not (uplink or unknown_peer or through_ap) and lldp_complete and mac_complete and lag_complete
                judged.append((row, local, peers, interface, vlan_id, behind, uplink, unknown_peer, through_ap, edge))
            # FortiLink VLAN configuration only describes a confirmed edge port: one read, then.
            if serial and any(item[-1] for item in judged):
                memberships, memberships_complete = managed_detail('port_vlan')
            for row, local, peers, interface, vlan_id, behind, uplink, unknown_peer, through_ap, edge in judged:
                if through_ap and not uplink:
                    miss(vantage, 'wifi_station', 'client_ap_association_unverified', row['port'])
                elif not uplink and not edge:
                    miss(vantage, 'edge', 'aggregation_not_verified' if not lag_complete and lldp_complete and mac_complete and not unknown_peer
                         else 'lldp_or_mac_incomplete')
                member = next((r for r in memberships if physical(r['port']) == local), None)
                def membership_for(vlan):
                    membership = port_vlan.membership(member if memberships_complete else None, vlan)
                    if member and member.get('source') == 'configuration':
                        membership['source'] = 'configuration'
                    return membership
                membership = membership_for(vlan_id)
                if (membership['tagging'] == 'missing' and (edge if serial else candidates)
                        and (serial or port_vlan.BINDINGS.get(profile_of(auth)) in auth.enabled_queries)):
                    miss(vantage, 'port_vlan', 'vlan_membership_missing', row['port'])
                finding = {
                    'vantage': vantage, 'mac': row['mac'], 'port': row['port'],
                    'vlan_id': vlan_id, 'vlan_name': row.get('vlan_name'), 'vlan_membership': membership,
                    'edge': edge, 'behind': behind if edge or through_ap else None,
                    'role': ('transit' if uplink else 'edge_behind_' + behind if edge and behind else
                             'edge' if edge else 'behind_ap' if through_ap else 'unverified'),
                    'lldp_neighbors': peers, 'interface': interface or None,
                }
                if edge and port_vlan_id is not None:
                    finding['requested_vlan_membership'] = membership_for(port_vlan_id)
                result['findings'].append(finding)
                if vlan_id is None:
                    miss(vantage, 'vlan', 'vlan_id_absent')
            progress(result)
        parallel(mac_scopes, read_mac)
        l3_future.result()
        # Late ARP/ND replies may resolve a different MAC for the same IP. Reuse
        # every captured MAC table and its auxiliary reads before claiming coverage.
        def correlate_late(captured):
            auth, serial, vantage, rows, complete, searched = captured
            matches = [row for row in rows if row['mac'] in macs - searched]
            if matches:
                read_details((auth, serial, vantage, {'managed_switch': serial} if serial else None, matches, complete))
        parallel(captures, correlate_late)
        parallel(deferred, read_details)
        trunk_paths, trunk_ambiguous = [], False
        if managed_tables:
            targets = {a.alias: a for a in auths}
            managed = [(_section(a), serial, *data) for a, serial, *data in captures if serial]

            def read_trunk(target, *args):
                return capture(targets[target.alias], *args)

            def read_detail(target, *args):
                return detail_capture(targets[target.alias], *args)

            trunk_paths, trunk_ambiguous = fortinet(
                'follow_managed_trunks', captures=managed, macs=macs, capture=read_trunk,
                detail_capture=read_detail, miss=miss)
        if trunk_paths:
            result['trunk_paths'] = trunk_paths
        if client_mac:
            ap_ports = {(item['vantage'], physical(item['port'])) for item in result['findings'] if item['edge']}
            result['client_mac_observations'] = [
                {'vantage': vantage, 'mac': client_mac, 'port': row['port'], 'vlan_id': row['vlan_id'],
                 'source': managed_tables['mac_entry'] if serial else 'mac_table'}
                for _, serial, vantage, rows, complete, _ in sorted(captures, key=lambda capture: capture[2]) if complete
                for row in rows if row['mac'] == client_mac and (vantage, physical(row['port'])) in ap_ports]
        if not switch_count:
            miss(None, 'mac_entry', 'no_enrolled_switch_reader')
        # An unresolved MAC may be a router's own address. Only then consult
        # the enrolled IPv4 ARP readers, within the same transport/time budget.
        # Linux hosts may have only self/static FDB rows: their neighbor cache
        # still supplies IP/MAC and the host interface, without asserting an edge.
        # Ordinary MAC edge lookups keep their existing reads.
        if (kind == 'mac' and not own_interfaces
                and not any(item['edge'] for item in result['findings'])):
            arp_fallback = not switch_count or any(item['role'] == 'transit' for item in result['findings'])
            def fallback(auth):
                rows, complete = capture(auth, 'neighbor_l3')
                with state_lock:
                    if complete:
                        arp_complete.add(auth.alias)
                    observations.extend({'vantage': auth.alias, **row} for row in rows if row.get('mac') == value)
            parallel([a for a in auths if (arp_fallback and 'arp_table' in l3_queries(a))
                      or 'neighbors' in l3_queries(a)], fallback)
        # A family whose neighbour cache names no egress port says when an observation leaves the edge open.
        for auth in auths:
            steps = family_of(auth)
            if hasattr(steps, 'edge_unobserved') and steps.edge_unobserved(
                    auth, mac_reader, result['findings'], observations, macs):
                miss(auth.alias, 'edge', 'bridge_port_not_observed')
        # EOS, NX-OS, Junos, EXOS and FortiOS do not list their own addresses in ARP. Only when
        # nothing located the endpoint, the interface address table of each target that can
        # still own it is read once, within the same budget.
        if not own_interfaces and not any(item['edge'] for item in result['findings']):
            owned_addresses.update(a for a in ({value} if kind == 'ip' else {o['ip'] for o in observations if o.get('ip')})
                                   if ':' not in a)
            parallel([a for a in auths if owned_addresses and may_own(a)],
                     lambda auth: capture(auth, 'ip_interface'))
    except LimitReached as exc:
        miss(None, 'budget', str(exc))
    finally:
        l3_background.shutdown(wait=True)
    result['reads'] = budget.reads
    result['elapsed_seconds'] = round(budget.now() - budget.started, 3)
    edges = [item for item in result['findings'] if item['edge']]
    result['own_interfaces'] = own_interfaces
    if not edges and not own_interfaces:
        # A transit observation cannot locate an endpoint; distinguish enrolled neighbours
        # from links that lead beyond the checked inventory.
        for item in result['findings']:
            if item['role'] == 'transit':
                reader = next(a for a in auths if item['vantage'] == a.alias
                              or item['vantage'].startswith(a.alias + '/'))
                try:
                    known = any(enrolled_peer(n, reader) for n in item['lldp_neighbors'])
                except LimitReached as exc:
                    miss(None, 'budget', str(exc))
                    continue
                miss(item['vantage'], 'edge', 'endpoint_not_seen_on_neighbor_target' if known
                     else 'edge_beyond_enrolled_targets', item['port'])
    result['reads'] = budget.reads
    result['elapsed_seconds'] = round(budget.now() - budget.started, 3)
    if (trunk_ambiguous or len(macs) > 1
            or len({item['target'] for item in own_interfaces}) > 1 or not own_interfaces and len(edges) > 1):
        result['verdict'] = 'ambiguous'
    elif own_interfaces:
        result['verdict'] = 'own_interface_of_target'
    elif result['missing']:
        result['verdict'] = 'incomplete'
    elif len(edges) == 1:
        result['verdict'] = 'located'
    else:
        result['verdict'] = 'not_found_in_checked_data'
    order = {a.alias: index for index, a in enumerate(auths)}
    def vantage_order(item):
        return order.get((item.get('vantage') or item.get('target') or '').split('/')[0], -1)
    for items in (result['findings'], result['vantage'], result['missing'], own_interfaces, observations):
        items.sort(key=vantage_order)
    unfinished = [a.alias for a in auths if any(
        m['vantage'] == a.alias or (m['vantage'] or '').startswith(a.alias + '/')
        for m in result['missing'])]
    result['coverage'] = {'complete': not result['missing'], 'requested_targets': [a.alias for a in auths],
                          'completed_targets': [a.alias for a in auths if a.alias not in unfinished],
                          'unfinished_targets': unfinished}
    return result
