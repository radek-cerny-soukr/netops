# The configuration record codec of NetOps 1.0.19, verbatim: `_encode_saved_snapshot` and `_decode_saved_snapshot`
# of components/netops-helper/src/netops_helper/configuration.py (see PROVENANCE.md). The tests run these two
# functions in a copy of the namespace of the current module, so that a record written by the current Helper is
# checked with the key set and the validation that 1.0.19 applies. Not importable on its own.


def _encode_saved_snapshot(snapshot, target, identity, approved, *, origin=None, started=None):
    # JSON encoding is bounded before constructing the serialized copy.
    _budget(8 * snapshot.text.total + 65536)
    record = dict(version=1, target=target, snapshot_id=identity, approved_at=approved,
                  section=snapshot.section, firmware=list(snapshot.firmware), profile=snapshot.profile,
                  include_defaults=snapshot.include_defaults, metadata=snapshot_metadata(snapshot),
                  redacted_count=snapshot.redacted_count, content_sha256=snapshot.text.sha256,
                  text=snapshot.text.page(0, snapshot.text.total)[0], redaction_version=snapshot.redaction_version)
    if origin is not None:
        record.update(version=2, origin=origin)
    if started is not None:
        # Only backups carry the start of the device read; it bounds the Admin correlation window.
        if origin != 'backup' or _UTC_PATTERN.fullmatch(started) is None or started > approved:
            raise ValueError('invalid capture start time')
        record['started_at'] = started
    data = json.dumps(record, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    if len(data) > BASELINE_FILE_BYTES:
        raise ConfigurationBaselineError('configuration baseline exceeds storage limit')
    return data



def _decode_saved_snapshot(path, target, auth, platform, *, staged=0, key=None, dir_fd=None, history=False):
    from netops.files import read_private
    from .history.store import _strict_json

    # Bound allocation by this target's current limits, including JSON escaping.
    maximum = _saved_snapshot_limit(auth)
    maximum += _ADC_ARCHIVE_OVERHEAD if key is not None else 0
    name = path if dir_fd is None else path.name
    info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    _budget(staged + 8 * min(info.st_size, maximum))
    raw = read_private(name, maximum, owner=os.getuid(), dir_fd=dir_fd)
    if key is not None:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        start = len(_ADC_ARCHIVE_MAGIC)
        if len(raw) < _ADC_ARCHIVE_OVERHEAD or not raw.startswith(_ADC_ARCHIVE_MAGIC):
            raise ValueError()
        try:
            raw = AESGCM(key).decrypt(raw[start:start + 12], raw[start + 12:], _ADC_ARCHIVE_MAGIC)
        except InvalidTag:
            raise ValueError() from None
    record = _strict_json(raw)
    version = record.get('version') if type(record) is dict else None
    origin = 'read'
    extra_keys = set()
    if history and type(version) is int and version == 2:
        extra_keys = {'origin'}
        origin = record.get('origin')
        if origin not in ('read', 'backup'):
            raise ValueError()
        if 'started_at' in record:
            # Backups written before the start time was kept stay readable without it.
            started = record['started_at']
            if (origin != 'backup' or type(started) is not str or _UTC_PATTERN.fullmatch(started) is None
                    or type(record.get('approved_at')) is not str or started > record['approved_at']):
                raise ValueError()
            time.strptime(started, _UTC_FORMAT)
            extra_keys.add('started_at')
    elif type(version) is not int or version != 1:
        raise ValueError()
    if type(record) is dict and 'redaction_version' in record:
        # docs/security/redaction-versions.md: records written from 1.0.18 on name their redaction version.
        extra_keys = extra_keys | {'redaction_version'}
        redaction_version = record['redaction_version']
        if type(redaction_version) is not int or redaction_version not in (1, SECRET_CLASS_REDACTION_VERSION):
            raise ValueError()
    else:
        redaction_version = 1
    if (type(record) is not dict or set(record) != {
            'version', 'target', 'snapshot_id', 'approved_at', 'section', 'firmware', 'profile',
            'include_defaults', 'metadata', 'redacted_count', 'content_sha256', 'text'} | extra_keys or
            record['target'] != target or type(record['section']) is not str or
            type(record['include_defaults']) is not bool or
            type(record['snapshot_id']) is not str or re.fullmatch('cfg_[0-9a-f]{32}', record['snapshot_id']) is None or
            type(record['approved_at']) is not str or
            re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', record['approved_at']) is None or
            type(record['firmware']) is not list or
            type(record['redacted_count']) is not int or record['redacted_count'] < 0 or
            type(record['text']) is not str):
        raise ValueError()
    _snapshot_profile(record['profile'], platform)
    if history:
        time.strptime(record['approved_at'], '%Y-%m-%dT%H:%M:%SZ')
    if platform == 'extreme_exos' and origin == 'backup':
        from . import config_exos_adapter

        if record['profile'] != config_exos_adapter.PROFILE or not config_exos_adapter.firmware_record(tuple(record['firmware'])):
            raise ValueError()
    if platform in ('cisco_ios', 'cisco_xe'):
        # startup stores image family (and XE train) in addition to the public firmware fields.
        # Validate with the same authority as cached config_read; optional fields may be None.
        from . import config_cisco_ios_adapter, config_cisco_xe_adapter
        adapter = config_cisco_ios_adapter if platform == 'cisco_ios' else config_cisco_xe_adapter
        if not adapter.firmware_record(tuple(record['firmware'])):
            raise ValueError()
    elif (not 2 <= len(record['firmware']) <= 3 or
          any(type(v) is not str or len(v) > 256 for v in record['firmware'])):
        raise ValueError()
    profile = record['profile']
    if (platform in ('fortios', 'fortiadc', 'ruckus_unleashed') and
            profile_redaction_version(platform, profile) != redaction_version):
        # The profile names the scheme that wrote the text; a record whose version field says otherwise is not read.
        raise ValueError()
    predecessor = released = False
    if platform == 'fortios' and record['profile'] != PROFILE:
        from . import config_fortios
        # An older full policy may have saved credentials in otherwise valid records. Only the current policy, the
        # 1.0.17 policy of the same firmware (version 1, config_fortios.legacy_identifier) and its listed
        # predecessor (config_fortios.predecessor_identifier, the LLDP TLV fields) are read.  A version 1 record is
        # paged as stored and compared only with version 1 records.
        firmware, backup = tuple(record['firmware']), origin == 'backup'
        if redaction_version == SECRET_CLASS_REDACTION_VERSION:
            policy = config_fortios.policy_for(firmware, backup=backup)
            current = policy.identifier
            if record['profile'] != current:
                # A record of the 1.0.18 value rules is read through the projection of the current value rules
                # (project_released, below): the text the current policy gives for the same capture.
                if record['profile'] != config_fortios.released_identifier(firmware, backup=backup):
                    raise ValueError()
                profile, released = current, policy.empty_public_fields
        else:
            current = config_fortios.legacy_identifier(firmware, backup=backup)
            if record['profile'] != current:
                if record['profile'] != config_fortios.predecessor_identifier(firmware, backup=backup):
                    raise ValueError()
                predecessor = current
    if key is not None:
        from . import config_fortiadc

        if (record['section'] != 'all' or not record['include_defaults'] or
                len(record['firmware']) != 3):
            raise ValueError()
        if record['profile'] not in config_fortiadc.readable_identifiers(tuple(record['firmware'])):
            # A 1.0.18 archive is read through the projection of the current value rules (project_released).
            if record['profile'] != config_fortiadc.released_identifier(tuple(record['firmware'])):
                raise ValueError()
            policy = config_fortiadc.policy_for(tuple(record['firmware']))
            profile, released = policy.identifier, policy.empty_public_fields
    metadata = _capture_metadata(record['metadata'] if record['profile'] != PROFILE else None)
    if origin == 'backup' and (record['section'] != 'all' or record['profile'] == PROFILE or not metadata or
                               record['include_defaults'] != (platform == 'fortiadc') or
                               dict(metadata).get('comparison_view', 'running') != 'running'):
        raise ValueError()
    maximum = auth.configuration_limits.all_bytes if record['section'] == 'all' else auth.configuration_limits.section_bytes
    builder = ContentBuilder(maximum, serialized_markers=False)
    try:
        builder.add(record['text'])
        content = builder.finish()
    finally:
        builder.close()
    if content.sha256 != record['content_sha256']:
        raise ValueError()
    redacted_count = record['redacted_count']
    projection = None
    if released is not False:
        # docs/security/redaction-versions.md, rule 1: a record of 1.0.18 is read as the record the current value rules
        # give for the same capture; the file stays as stored. Its content hash, placeholder count and withheld lines
        # are those of the projected text. Nothing else derives from a hidden value: a full record keeps no digest of
        # one (store refuses hidden records for a full profile, _capture_metadata has a closed set of keys) and a
        # retained record is never compared by hidden records, also for an account with full visibility.
        projection = lambda text: project_released(text, platform, empty_public_fields=released)
    elif (platform in ('fortios', 'fortiadc') and redaction_version == SECRET_CLASS_REDACTION_VERSION and
          record['profile'] != PROFILE):
        # Read projection of class credential-attribute (1.0.19) for every record of redaction version 2: the same
        # identifier, the text the current capture gives (docs/security/redaction-versions.md).
        projection = lambda text: project_released(text, platform, released=False)
    elif platform in ('juniper_junos', 'juniper_junos_els'):
        from . import config_junos_adapter
        if record['profile'] == config_junos_adapter.PROFILE:
            projection = config_junos_adapter.project_credential_attributes
    if projection is not None:
        text, withheld, masks = projection(record['text'])
        if masks:
            builder = ContentBuilder(maximum, serialized_markers=False)
            try:
                builder.add(text)
                content = builder.finish()
            finally:
                builder.close()
            redacted_count += withheld
            counted = {key: list(value) if type(value) is tuple else value for key, value in metadata}
            if 'credential_redactions' in counted:
                counted['credential_redactions'] += masks
                metadata = _capture_metadata(counted)
    if predecessor and config_fortios.predecessor_equivalent(content.lines(), record['metadata']):
        # The stored text and metadata are what the current policy gives for the same capture: the record is
        # compared and paged as one of the current policy. Otherwise it keeps its own identifier: readable and
        # comparable with records of that identifier only.
        profile = predecessor
    loaded = Snapshot(scope(auth, platform), content, HiddenRecords(), time.monotonic(),
                      redacted_count, record['section'], tuple(record['firmware']),
                      profile, record['include_defaults'], metadata, historical=True,
                      origin=origin, captured_at=record['approved_at'], started_at=record.get('started_at'),
                      redaction_version=redaction_version)
    _baseline_safe(loaded, auth)
    return record, loaded


