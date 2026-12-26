"""The configuration read of Switch Engine (EXOS) in the Helper: identity, capture and the comparison with a saved file.

`engine` is the Helper engine (transport, refusals and page fields) and `configuration` its configuration module
(snapshots, limits and redaction). Both are read at each use."""

from __future__ import annotations

import re

from netops_core import session as core_session
from netops_core import ssh as core_ssh
from netops_core.read.config_read import (
    CONFIG_PLATFORM_NOT_SUPPORTED, IDENTITY_UNVERIFIABLE, ConfigurationTransportFailed,
)

from ..disclosure import config_exos, config_exos_adapter as adapter
from ..identity import exos_config


def _exos_config_read(engine, configuration, auth, section, include_all, snapshot_id, offset, limit, redaction,
                      include_defaults, view, *, persist=False):
    """ExtremeXOS configuration read with the adapter's fixed read command, through the accepted config_exos consumer (one admitted option set)."""
    try:
        return _exos_capture(engine, configuration, auth, section, include_all, snapshot_id, offset, limit, redaction,
                             include_defaults, view, persist=persist)
    except ConfigurationTransportFailed as failure:
        return {'ok': False, 'target': auth.alias, 'platform': adapter.PLATFORM,
                'section': section, **engine._transport_failure(failure.code, auth)}


def _exos_identity(engine, auth, *, include_switch=False):
    """Exactly two protected exec identity reads; anything inconclusive withholds before the capture."""
    outputs = []
    for command in adapter.IDENTITY_COMMANDS:
        try:
            rc, status = engine.read_from_device(auth, adapter.PLATFORM, command)
        except Exception as exc:
            engine._raise_transport(exc)
            raise ValueError('configuration transport-failed during identity read; output withheld') from None
        if rc != 0 or type(status) is not str or engine._cli_refused(adapter.PLATFORM, status):
            engine._identity_refused()
        try:
            if command == 'show version':
                adapter.version_identity(status)
        except ValueError:
            raise engine.ConfigurationRefusal(CONFIG_PLATFORM_NOT_SUPPORTED, IDENTITY_UNVERIFIABLE) from None
        outputs.append(status)
    try:
        identity = adapter.verify_identity(*outputs)
        return (*identity, outputs[1]) if include_switch else identity
    except ValueError:
        raise engine.ConfigurationRefusal(CONFIG_PLATFORM_NOT_SUPPORTED, IDENTITY_UNVERIFIABLE) from None


def _exos_dirty(engine, auth, hostname):
    platform = 'exos'
    address = engine._resolve_target_ipv4(auth)[0]
    known_hosts_line = engine.host_key_line(auth, address, platform)
    anchor = (hostname + '.').encode('ascii')
    with engine._paced_connection(address, auth.port, platform):
        with core_session.Session(address, auth.port, auth.login, engine.DeviceCredential(auth),
                                  known_hosts_line, legacy_ssh=auth.legacy_ssh,
                                  timeout_seconds=engine._SSH_LOGIN_TIMEOUT_SECONDS) as session:
            kind, _ = session.expect([b'\n' + anchor, b'\n* ' + anchor, b'\nSlot-', b'\n* Slot-'],
                                     engine._SSH_LOGIN_TIMEOUT_SECONDS)
            if kind >= 2:
                _, slot = session.expect(anchor, engine._SSH_LOGIN_TIMEOUT_SECONDS)
                if re.fullmatch(rb'[0-9]+ ' + re.escape(anchor), slot) is None:
                    raise ValueError('unverified Switch Engine stack prompt')
            _, tail = session.expect([b'# ', b'> '], engine._SSH_LOGIN_TIMEOUT_SECONDS)
    if re.fullmatch(rb'[0-9]+ [#>] ', tail) is None:
        raise ValueError('unverified Switch Engine prompt')
    return kind in (1, 3)


def _exos_live_diff(engine, auth, base, offset, secret_offset):
    if offset or secret_offset:
        raise ValueError('a live configuration comparison does not have continuation pages')
    try:
        firmware, _, switch = _exos_identity(engine, auth, include_switch=True)
    except ConfigurationTransportFailed as failure:
        return {'ok': False, 'target': auth.alias, 'platform': adapter.PLATFORM,
                **engine._transport_failure(failure.code, auth)}
    try:
        hostname, selected, booted, saved = adapter.comparison_source(switch, base)
    except ValueError:
        return {'ok': False, 'target': auth.alias, 'platform': adapter.PLATFORM,
                'comparison_complete': False, 'reason': 'saved_configuration_unverified'}
    # the counted form (identity.exos_config.counted_body): the one-shot answer without | count is empty above about
    # 8 KB although the files differ (X440-G2), so only an answer with its matching Total lines counts, and any other
    # answer is difference_unverified, never no difference
    command = exos_config.counted_comparison_command(saved)
    response = {'ok': True, 'target': auth.alias, 'platform': adapter.PLATFORM, 'view': 'running',
                'origin': 'device', 'saved_configuration': saved, 'selected_configuration': selected,
                'booted_configuration': booted, 'firmware': dict(zip(('model', 'version', 'build'), firmware)),
                **engine._config_firmware_fields(adapter, firmware)}

    missing = []
    try:
        if saved not in (selected, booted):
            rc, files = engine.read_from_device(auth, adapter.PLATFORM, 'ls')
            if rc or saved not in files.split():
                raise ValueError('saved configuration file was not found')
        rc, output = engine.read_from_device(auth, adapter.PLATFORM, command)
        if rc != 0 or engine._cli_refused(adapter.PLATFORM, output):
            missing.append('difference_refused')
        else:
            removed, added = adapter.diff_counts(exos_config.counted_body(output), saved)
            response.update(content_changed=bool(removed or added), added_lines=added, removed_lines=removed,
                            hidden_changed_lines=removed + added)
    except core_ssh.OutputLimitError:
        missing.append('difference_unverified')
    except (core_ssh.SshError, ConfigurationTransportFailed):
        missing.append('difference_transport_failed')
    except ValueError:
        missing.append('difference_unverified')
    try:
        response['dirty'] = _exos_dirty(engine, auth, hostname)
    except (ValueError, OSError, core_ssh.SshError, core_session.SessionError):
        response['dirty'] = None
        missing.append('prompt_unverified')
    return {**response, 'comparison_complete': not missing, 'missing': missing}


def _exos_capture(engine, configuration, auth, section, include_all, snapshot_id, offset, limit, redaction,
                  include_defaults, view, *, persist=False):
    platform = adapter.PLATFORM
    command = adapter.read_command(section, include_all, include_defaults, redaction)
    configuration.page_arguments(offset, limit)
    # The credentials plus the private session handoff: what the proxy and worker redact from the reply.
    # Only redaction input; the snapshot scope stays the target/credential HMAC.
    forbidden = auth.redaction_secrets
    with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, platform)):
        if snapshot_id:
            cached = configuration.get_full_snapshot(auth, snapshot_id, section, platform=platform,
                                                       include_defaults=include_defaults)
            if cached.profile != adapter.PROFILE or not adapter.firmware_record(cached.firmware):
                raise ValueError('configuration snapshot policy mismatch')
            if configuration.response_content(cached.text, forbidden) is not cached.text:
                # The session gained a secret after this capture: refuse, a fresh capture redacts it.
                raise engine._pagination_refused(engine._CONFIG_REDACTION_CHANGED)
            text, count, firmware, identity = cached.text, cached.redacted_count, cached.firmware, snapshot_id
            metadata = configuration.snapshot_metadata(cached)
            stored_backup = cached.origin == 'backup'
        else:
            if snapshot_id != '' or offset != 0:
                raise ValueError('a nonzero page offset requires an existing snapshot')
            stored_backup = False
            firmware, metadata = _exos_identity(engine, auth)
            capture = config_exos.StreamRedactor(forbidden, section, limits=auth.configuration_limits,
                                                 budget=configuration._budget)
            try:
                try:
                    rc, raw = engine.read_from_device(auth, platform, command,
                                               stdout_consumer=configuration.bounded_consumer(capture.feed))
                except core_ssh.OutputLimitError:
                    raise ValueError('configuration capture-limit-exceeded; output withheld') from None
                except core_ssh.OutputConsumerError as exc:
                    failure = exc.__context__
                    if isinstance(failure, configuration.ConfigurationBudgetError):
                        raise configuration.ConfigurationBudgetError(
                            'configuration memory budget exhausted for target; output withheld') from None
                    if isinstance(failure, configuration.ConfigurationRefusedError):
                        raise configuration.ConfigurationRefusedError() from None
                    if isinstance(failure, configuration.ConfigurationRedactionError):
                        raise configuration.ConfigurationRedactionError(failure.reason, line=failure.line) from None
                    raise configuration.ConfigurationRedactionError('redaction-unverifiable') from None
                except (configuration.ConfigurationRedactionError, configuration.ConfigurationBudgetError,
                        configuration.ConfigurationRefusedError):
                    raise
                except ValueError as exc:
                    engine._raise_transport(exc)
                    raise ValueError('configuration transport-contract-failed; output withheld') from None
                except Exception as exc:
                    engine._raise_transport(exc)
                    raise ValueError('configuration transport-failed during capture; output withheld') from None
                if rc != 0:
                    raise ValueError('configuration device-refused during capture; output withheld')
                if raw:
                    raise ValueError('configuration transport-contract-failed; output withheld')
                text, hidden, count = capture.finish()
                metadata = adapter.assess(metadata, capture.summary())
                # The stored, hashed and paged text is what the client receives after proxy and worker.
                text = configuration.response_content(text, forbidden)
                identity = configuration.store(auth, text, hidden, count, section, firmware,
                                               platform=platform, profile=adapter.PROFILE,
                                               include_defaults=include_defaults, metadata=metadata)
            except configuration.ConfigurationRedactionError as exc:
                raise ValueError('configuration ' + exc.reason + exc.location + '; output withheld') from None
            except configuration.ConfigurationRefusedError:
                raise ValueError('configuration device-refused during capture; output withheld') from None
            except ValueError:
                raise
            except Exception:
                raise ValueError('configuration capture-failed; output withheld') from None
            finally:
                capture.close()
        capture = hidden = cached = None
        try:
            if persist:
                return configuration.retain_backup(auth, identity, section, platform=platform)
            view_fields = engine._filtered_view(
                configuration, identity, view, offset, limit,
                lambda: configuration.get_full_snapshot(auth, identity, section, platform=platform,
                                                        include_defaults=include_defaults), forbidden,
                current=bool(snapshot_id))
            response = {'ok': True, 'target': auth.alias, 'platform': platform, 'view': 'running',
                        'snapshot_id': identity, 'snapshot_sha256': configuration.content_digest(text),
                        'redaction_profile': adapter.PROFILE,
                        'redaction_version': configuration.profile_redaction_version(platform, adapter.PROFILE),
                        'redacted_count': count,
                        'redaction': 'full', 'include_defaults': include_defaults, 'capture_complete': True,
                        'section': section, 'command': command, **metadata,
                        'firmware': dict(zip(('model', 'version', 'build'), firmware)),
                        **engine._config_firmware_fields(adapter, firmware, backup=stored_backup), **view_fields}
            text = None
            return response
        except BaseException:
            if not snapshot_id:
                configuration.discard_snapshot(identity)
            raise
