"""Narrow ExtremeXOS wiring for the public ``config_read`` (verification).

Only one documented option set is admitted: platform ``exos``, redaction ``full``,
section ``all`` with ``include_all`` true, no defaults, running view.  The live identity (model, image)
must be read conclusively; it is compared with the tested identities: another
model or image is read too and reported as ``firmware_support`` ``untested``, never refused
for its version.  The consumer :class:`config_exos.StreamRedactor` returns every line and masks only the
values of the secret classes (redaction version 2, ``secret_syntax_exos``); this module only checks request
options and identity and names the profile.

Evidence for the tested identities (real captures, anonymized):

* ``tests/fixtures/real/exos/dom_33.7.1.6_20261114/sample_a-version.txt`` -- ``show version``:
  ``ExtremeXOS version 33.7.1.6 33.7.1.6-patch1-11`` (it does not name the model);
* ``tests/fixtures/real/exos/x440g2-12p-10g4_33.7.1.6/switch.txt`` -- ``show switch``:
  ``System Type: X440G2-12p-10G4`` with primary image 33.7.1.6 patch1-11 booted;
* ``tests/fixtures/real/exos/switch-config-20261118/`` -- real-derived reads from both models;
* ``tests/fixtures/real/exos/switch-engine_33.7.1.6-patch1-32/`` -- ``show version`` and ``show switch`` of a
  5320-48T-8XE and a 4220-12P-4X with Switch Engine 33.7.1.6-patch1-32 (live config_read and config_diff;
  no live config_backup, so a backup of these switches stays ``untested``).

The model is never derived from a part number or serial number.  No other model or image is listed as
tested without captured evidence.

Core reports the connection-level firmware warning separately from this field.
"""

import hashlib
import json
import re

from netops_core import platforms, tested
from netops_core.api import Family
from netops_core.identity import image_banners

from .. import verified_builds
from ..identity import exos_config, tested_builds
from .config_exos import MASK, REDACTION_VERSION

PLATFORM = 'exos'
COMMAND = 'show configuration'
IDENTITY_COMMANDS = ('show version', 'show switch')


def _config_image(capture):
    (model, build), = verified_builds(PLATFORM, (capture,))
    release, _, patch = build.partition('-')
    return model, release, patch


# These two config captures require a model even though the connection does not.
TESTED = _config_image(tested_builds.SE_X440)
TESTED_VM = _config_image(tested_builds.SE_VM)
# Universal hardware with the Switch Engine banner, live config_read and config_diff of 2026-12-06 (System Type of
# show switch). Kept out of POLICY_DESCRIPTOR: another tested identity changes no redaction, so the snapshots and
# baselines of this profile stay comparable.
TESTED_SWITCH_ENGINE = tuple(_config_image(pair) for pair in tested_builds.SE_UNIVERSAL)
TESTED_NAME = platforms.display_name(PLATFORM)
IDENTITY_MAX_BYTES = 65536

# A small explicit policy version descriptor; a change of any item (consumer policy version, redaction version,
# mask, first tested identity, capture command) is a new profile, and cached snapshots of the old one are refused:
# a snapshot, backup or baseline of redaction version 1 (the allowlist of 1.0.17) is neither paged nor compared
# with a capture of version 2 (config_snapshot_incomparable); take a fresh capture.
# exos-secret-classes-2: a quoted account password keeps its quotes around the mask; a snapshot,
# backup or baseline of the earlier profile is refused instead of being compared line by line with the new form.
POLICY_DESCRIPTOR = (PLATFORM, 'config_exos.StreamRedactor', 'exos-secret-classes-2',
                     ('redaction_version', REDACTION_VERSION), MASK, COMMAND, IDENTITY_COMMANDS, TESTED)
PROFILE = PLATFORM + '-full-1:' + hashlib.sha256(
    json.dumps(POLICY_DESCRIPTOR, separators=(',', ':')).encode('ascii')).hexdigest()

VISIBILITY = ('account-rights-not-verified',)

_CONTROL = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f  �]')
# The line after the booted ``Primary ver``/``Secondary ver`` line: its patch, or (no patch) the next
# label of show switch, which starts in the first column.
_NEXT_LABEL = re.compile(r'[A-Za-z][^:\n]*:.*')
_IMG = re.compile(r'Switch[ \t]*:.*[ \t]IMG:[ \t]*([0-9]+(?:\.[0-9]+){3})[ \t]*')
_TYPE = re.compile(r'System Type:[ \t]*([A-Za-z0-9][A-Za-z0-9_.+-]{0,63})[ \t]*')
_BOOTED = re.compile(r'Image Booted:[ \t]*(primary|secondary)[ \t]*')
_PATCH = re.compile(r'[ \t]+(patch[0-9]+-[0-9]+)[ \t]*')
_CONFIG_NAME = r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}'


def live_comparison(base, other):
    """Whether the snapshot selectors request a device-side comparison."""
    return isinstance(base, str) and other == 'running' and (base in ('saved', 'booted') or
                                   re.fullmatch('saved:' + _CONFIG_NAME, base) is not None)


def comparison_source(switch, base):
    lines = _lines(switch)

    def field(label, pattern):
        return _one(lines, label, re.compile(re.escape(label) + r'[ \t]*(' + pattern + ')'))[0][1]

    def configuration_file(label):
        try:
            return field(label, _CONFIG_NAME + r'\.cfg')
        except ValueError:
            return None

    hostname = field('SysName:', r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}')
    selected = configuration_file('Config Selected:')
    booted = configuration_file('Config Booted:')
    if base == 'booted':
        saved = booted
    elif base == 'saved':
        saved = selected
    else:
        saved = base.removeprefix('saved:') + '.cfg'
    if saved is None:
        raise ValueError('saved configuration file could not be verified')
    return hostname, selected, booted, saved


def diff_counts(text, saved):
    """Count verified changes without exposing their contents."""
    changes = exos_config.difference_lines(text, saved)
    removed = sum(line.startswith('-') for line in changes)
    return removed, len(changes) - removed


def read_command(section, include_all, include_defaults, redaction='full', view='running'):
    """The capture command for the only admitted option set; anything else is refused before SSH."""
    if (type(section) is not str or section != 'all' or include_all is not True or
            include_defaults is not False or redaction != 'full' or view != 'running'):
        raise ValueError('config_platform_not_supported: exos supports only redaction full, '
                         'section all with include_all true and include_defaults false')
    return COMMAND


def _lines(text):
    if (type(text) is not str or not text or len(text.encode('utf-8')) > IDENTITY_MAX_BYTES or
            _CONTROL.search(text.replace('\n', '').replace('\r', '').replace('\t', ''))):
        raise ValueError('configuration identity could not be verified')
    return text.replace('\r\n', '\n').replace('\r', '\n').split('\n')


def _one(lines, prefix, pattern):
    """Exactly one line starts with ``prefix`` and it fully matches ``pattern``."""
    found = [line for line in lines if line.lstrip(' \t').startswith(prefix)]
    if len(found) != 1:
        raise ValueError('configuration identity could not be verified')
    match = pattern.fullmatch(found[0].strip(' \t'))
    if match is None:
        raise ValueError('configuration identity could not be verified')
    return match, lines.index(found[0])


def version_identity(version):
    """(version, build) from ``show version``; build '' for an image without a patch.

    ValueError when absent, repeated or contradictory.
    """
    lines = _lines(version)
    # Exactly one line starts with ``Image``: the image banner, read through the Core identity interface. The patch
    # build is absent on an image without a patch (measured on EXOS-VM 33.6.1.14:
    # ``Image : ExtremeXOS version 33.6.1.14 by release-manager``, verification); such a build is ''.
    images = [line for line in lines if line.lstrip(' \t').startswith('Image')]
    found = image_banners(Family.EXTREME, images[0]) if len(images) == 1 else ()
    if len(found) != 1 or found[0].release is None:
        raise ValueError('configuration identity could not be verified')
    number, build = found[0].number, found[0].build
    switch_lines = [line for line in lines if line.lstrip(' \t').startswith('Switch')]
    if len(switch_lines) > 1:
        raise ValueError('configuration identity could not be verified')
    if switch_lines:
        img = _IMG.fullmatch(switch_lines[0].strip(' \t'))
        if img is None or img.group(1) != number:
            raise ValueError('configuration identity could not be verified')
    return number, build


def switch_identity(switch):
    """(model, booted version, booted build) from ``show switch``; build '' without a patch line.

    ValueError when not conclusive.
    """
    lines = _lines(switch)
    model = _one(lines, 'System Type', _TYPE)[0].group(1)
    booted = _one(lines, 'Image Booted', _BOOTED)[0].group(1)
    label = 'Primary ver' if booted == 'primary' else 'Secondary ver'
    pattern = re.compile(re.escape(label) + r':[ \t]*([0-9]+(?:\.[0-9]+){3})[ \t]*')
    found, index = _one(lines, label, pattern)
    following = lines[index + 1] if index + 1 < len(lines) else ''
    patch = _PATCH.fullmatch(following)
    if patch is not None:
        return model, found.group(1), patch.group(1)
    # no patch line: the image has no patch only when the next line is another label (or the end);
    # an indented line that is not a patch stays inconclusive
    if index + 1 >= len(lines) or (following == '' and index + 2 == len(lines)) or _NEXT_LABEL.fullmatch(following):
        return model, found.group(1), ''
    raise ValueError('configuration identity could not be verified')


def verify_identity(version, switch):
    """Firmware record (model, version, build) and honest visibility metadata.

    ValueError: inconclusive or contradictory identity.  A consistent identity of another model or image
    is returned as well; firmware_support() tells whether it is the tested one.
    """
    number, build = version_identity(version)
    model, booted_number, booted_build = switch_identity(switch)
    if (booted_number, booted_build) != (number, build):
        raise ValueError('configuration identity could not be verified')
    return (model, number, build), metadata()


def firmware_record(firmware):
    """True for a firmware record as verify_identity returns it (a stored snapshot is read back with it)."""
    if type(firmware) is not tuple or len(firmware) != 3 or not all(type(item) is str for item in firmware):
        return False
    model, number, build = firmware
    shown = _TYPE.fullmatch('System Type: ' + model)
    return (shown is not None and shown.group(1) == model and
            re.fullmatch(r'[0-9]+(?:\.[0-9]+){3}', number) is not None and
            (build == '' or re.fullmatch(r'patch[0-9]+-[0-9]+', build) is not None))


# The tested identities per function. config_read and config_diff have live evidence on Switch Engine
# 33.7.1.6-patch1-32; config_backup (and the pages of a stored backup) has none there, so it keeps the identities
# of 1.0.18: a backup of such a switch stays firmware_support untested until a live backup is measured.
READ_IDENTITIES = (TESTED, TESTED_VM, *TESTED_SWITCH_ENGINE)
BACKUP_IDENTITIES = (TESTED, TESTED_VM)


def firmware_support(firmware, *, backup=False):
    """Describe whether the model and image have lab evidence for config_read/config_diff or, with backup, config_backup."""
    model, number, build = firmware
    identities = [(label, (release + ' ' + patch).strip())
                  for label, release, patch in (BACKUP_IDENTITIES if backup else READ_IDENTITIES)]
    return tested.support(TESTED_NAME, (number + ' ' + build).strip(), identities,
                          model=model, function='config_backup' if backup else 'config_read')


def metadata():
    return {'config_scope': 'device-account-visible', 'configuration_complete': False,
            'identity_scope_verified': False, 'visibility_limitations': list(VISIBILITY)}


def assess(metadata_fields, summary):
    """Add the consumer summary and the existing limitation names it implies."""
    fields = dict(metadata_fields)
    fields['visibility_limitations'] = list(fields['visibility_limitations'])
    fields.update(summary)
    fields['configuration_complete'] = False
    if fields['unverified_count'] > fields['unsupported_format_count']:
        fields['visibility_limitations'].append('schema-fields-unverified')
    if fields['unsupported_format_count']:
        fields['visibility_limitations'].append('formats-not-verified')
    return fields
