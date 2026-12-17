"""Strict views of ``config_read`` and ``config_backup`` (disclosure mode ``strict``).

* ``config_read``: the allowlist grammar of the platform (``netops_core.disclosure_strict``, kind ``config``)
  projects the whole standard text of the snapshot: FortiOS and FortiADC by values (a FortiOS backup also hides its
  free-form labels), Ruckus Unleashed by sections, the indented and sentence grammars line by line; a platform
  without a grammar is hidden line by line (coverage ``none``). The Cisco selection of ``interface …``/``vlan …`` is
  made over the strict view of the whole capture, when the capture is taken: the grammars refuse a part of a
  configuration. Retained records, including version 1, are projected before paging.
  The snapshot keeps the standard text; the strict view is held next to it in the budget of the
  configuration snapshots, with its own ``content_sha256`` and ``snapshot_sha256`` over the projected text and a
  filter fingerprint that names the mode; paging restarts at offset 0 after a mode change (the projected text can
  have other offsets and an independent content digest).
  ``unverified_fields`` and the other values derived from the standard text are left out. A baseline approval
  uses the delivered view's hash and records its mode and layer.
* ``config_backup``: the reply names the archive only (``status``, ``snapshot_id`` and the outcome); the record
  stores the standard text in the format of a standard backup and is projected when it is read; its disclosure file
  names ``disclosure_at_capture`` and ``strict_layer_at_capture``.
* ``config_diff`` and ``config_drift``: both sides (snapshots, backups, baselines and records of every stored
  version) are projected as ``config_read`` projects them, and the projected texts are compared, including the
  positions and counts of their markers; a hidden value change that leaves the projection identical is not
  visible, as with the 1.0.17 allowlists.  The hidden records are not compared (``hidden_lines_compared: false``),
  so the reply has no ``secrets_changed`` fields.  A Junos comparison
  read from the device (``rollback:<n>``, ``candidate``) is projected with the Junos comparison grammar: a
  successful projection keeps the sign of a hidden line and counts its lines over the projected lines; a refused
  one returns unsigned markers without counts and with ``comparison_complete: false``.  The NX-OS startup/running
  captures store the configuration body without its ``!Command:`` frame (verified when the capture was taken); the
  grammar receives the frame again and its line is left out of the view, so both sides are projected like a framed
  capture.  ``unverified_fields`` of the capture metadata are left out.

In the standard mode the tools return their standard result unchanged.
"""
from __future__ import annotations

import hmac
from typing import Any, Callable

from netops_core import disclosure_strict
from netops_core.disclosure import config_strict as strict
from netops_core.disclosure.config_strict import (  # noqa: F401  (the public names of this module)
    BACKUP_FIELDS, CAPTURE_FIELDS, KIND, SECRET_FIELDS, STRICT_VIEW_EXPIRED, TEXT_FIELDS,
)
from netops_core.platforms import normalize as core_platform

from . import config_cisco_nxos_adapter, configuration, disclosure

# The constants and the pure parts of the strict view are the Core's (``netops_core.disclosure.config_strict``); what is
# left here is the part of the other families (the NX-OS frame, the Cisco sections, the Junos comparison).
SECTION_PLATFORMS = frozenset(("cisco_ios", "cisco_xe", "cisco_nxos"))
# The frame of the NX-OS running configuration (the command of the adapter) that the grammar requires as its first
# line.
NXOS_FRAME = "!Command: " + config_cisco_nxos_adapter.COMMAND + "\n"
JUNOS_PLATFORMS = frozenset(("juniper_junos", "juniper_junos_els"))
# The line counts of a Junos comparison read from the device.
DEVICE_COUNTS = ("added_lines", "removed_lines", "hidden_added_lines", "hidden_removed_lines", "unparsed_lines")
_coverage = strict.coverage
_project = strict.project
_whole_text = strict.whole_text
_device_counts = strict.device_counts


def _strict_fields(projection) -> dict[str, Any]:
    fields = {"strict_layer": projection.strict_layer, "strict_coverage": projection.coverage}
    if projection.refused is not None:
        fields["strict_refused"] = projection.refused
    return fields


def _snapshot_projection(platform: str, snapshot):
    """(projection, strict text) of a stored snapshot."""
    frame = NXOS_FRAME if platform == "cisco_nxos" and "comparison_view" in dict(snapshot.metadata) else ""
    projection = _project(platform, frame + _whole_text(snapshot.text), snapshot.firmware, snapshot.origin)
    text = projection.text
    if frame:
        # The first output line stands for the frame (one line, also when the stream is refused).
        text = text[text.find("\n") + 1:]
    return projection, text


def capture_section(auth, identity: str, platform: str, section: str, whole, stored, firmware) -> None:
    """At the capture of a Cisco section in the strict mode: store the section selected from the strict view of the
    whole capture as the strict view of the section snapshot (``stored``: its standard text)."""
    from . import config_cisco_projection

    if disclosure.mode(auth.alias) != disclosure.STRICT:
        return
    configuration._budget(8 * whole.total)
    projection = _project(platform, _whole_text(whole), firmware, "read")
    selected, matches = config_cisco_projection.select(configuration.strict_content(projection.text), platform,
                                                       section, auth.redaction_secrets)
    configuration.put_strict_view(auth, identity, platform, configuration.content_digest(stored),
                                  projection.strict_layer, _whole_text(selected),
                                  {**_strict_fields(projection), "section_matches": matches})


def _view(auth, identity: str, platform: str, section: str, source: str):
    layer = disclosure_strict.strict_layer()
    view = configuration.get_strict_view(auth, identity, platform, source, layer)
    if view is not None:
        return view
    if section != "all" and platform in SECTION_PLATFORMS:
        # The grammar needs the whole capture; only the section is stored.
        raise ValueError(STRICT_VIEW_EXPIRED)
    with configuration.capture(auth.configuration_limits, target=configuration.scope(auth, platform)):
        snapshot = configuration._scoped_snapshot(auth, identity, section, platform)
        if snapshot.text.sha256 != source:
            raise ValueError("configuration content changed; restart at offset 0")
        configuration._budget(8 * snapshot.text.total)
        projection, text = _snapshot_projection(platform, snapshot)
        snapshot = None
        return configuration.put_strict_view(auth, identity, platform, source, layer, text,
                                             _strict_fields(projection))


def config_read(
    auth: Any, target: str, platform: str, section: str, include_all: bool = False, snapshot_id: str = "",
    offset: int = 0, limit: int = 48000, redaction: str = "full", include_defaults: bool = False, *,
    contains: str | None = None, context: int = 0, content_sha256: str | None = None,
    filter_sha256: str | None = None, approve_baseline: bool = False, read: Callable[..., dict] | None = None,
) -> dict[str, Any]:
    """``config_read`` in the effective disclosure mode of the target."""
    from . import engine

    read = read or engine.config_read
    if disclosure.mode(target) != disclosure.STRICT:
        return read(auth, platform, section, include_all, snapshot_id, offset, limit, redaction, include_defaults,
                    contains=contains, context=context, content_sha256=content_sha256, filter_sha256=filter_sha256,
                    approve_baseline=approve_baseline)
    configuration.page_arguments(offset, limit)
    configuration.filter_arguments(contains, context, content_sha256, filter_sha256)
    if type(approve_baseline) is not bool:
        raise ValueError("invalid baseline approval")
    if approve_baseline and (not snapshot_id or content_sha256 is None or offset or contains is not None
                             or filter_sha256 is not None or context):
        raise ValueError("baseline approval requires an existing unfiltered snapshot and content_sha256")
    if offset and (contains is not None or filter_sha256 is not None) and (
            content_sha256 is None or filter_sha256 is None):
        raise ValueError("configuration filter continuation requires both fingerprints")
    if not snapshot_id and (content_sha256 is not None or filter_sha256 is not None):
        raise ValueError("configuration fingerprints require an existing snapshot")
    if offset and not snapshot_id:
        raise ValueError("a nonzero page offset requires an existing snapshot")
    # The standard read takes or checks the snapshot (scope, profile, session values); its page is not returned.
    result = read(auth, platform, section, include_all, snapshot_id, 0, 1, redaction, include_defaults)
    stored = result.get("platform")
    if result.get("ok") is not True or not isinstance(result.get("snapshot_id"), str) or not isinstance(stored, str):
        return {**{key: value for key, value in result.items() if key not in TEXT_FIELDS},
                "strict_layer": disclosure_strict.strict_layer(),
                "strict_coverage": _coverage(stored if isinstance(stored, str) else platform)}
    identity, source = result["snapshot_id"], result["snapshot_sha256"]
    view = _view(auth, identity, stored, section, source)
    text, total, matched = configuration.filtered_strict_view(identity, view, contains, context, offset,
                                                              auth.redaction_secrets)
    fingerprint = None
    if contains is not None:
        fingerprint = configuration.filter_digest(identity, contains, context, "strict")
        if filter_sha256 is not None and not hmac.compare_digest(filter_sha256, fingerprint):
            raise ValueError("configuration filter changed; restart at offset 0")
    if not approve_baseline and content_sha256 is not None and not hmac.compare_digest(
            content_sha256, configuration.content_digest(text)):
        raise ValueError("configuration content changed; restart at offset 0")
    if approve_baseline:
        result = read(auth, platform, section, include_all, snapshot_id, 0, 1, redaction, include_defaults,
                      content_sha256=content_sha256, approve_baseline=True, strict_view=view)
    response = {key: value for key, value in result.items() if key not in TEXT_FIELDS}
    response.update(snapshot_sha256=view.text.sha256, **dict(view.fields), **configuration.payload(text, offset, limit))
    if contains is not None:
        response.update(total_lines=total, matched_lines=matched, filter_sha256=fingerprint)
    return response


def config_backup(target: str, result: Any) -> Any:
    """The ``config_backup`` reply in the effective disclosure mode of the target."""
    if disclosure.mode(target) != disclosure.STRICT or not isinstance(result, dict):
        return result
    return strict.backup_view(result)


def _comparison_view(auth, refusals: list):
    """The side of a comparison: the strict view of the snapshot, held like the view of ``config_read``."""
    layer = disclosure_strict.strict_layer()

    def view(platform: str, identity: str, snapshot):
        source = snapshot.text.sha256
        found = configuration.get_strict_view(auth, identity, platform, source, layer)
        if found is None:
            configuration._budget(8 * snapshot.text.total)
            projection, text = _snapshot_projection(platform, snapshot)
            found = configuration.put_strict_view(auth, identity, platform, source, layer, text,
                                                  _strict_fields(projection))
        refused = dict(found.fields).get("strict_refused")
        refusals.append(refused)
        return found.text

    return view


def _device_comparison(result: dict[str, Any], limit: int) -> dict[str, Any]:
    """A Junos comparison read from the device, projected with the comparison grammar; its counts are those of the
    projected lines (a reply without a projected text has none)."""
    from . import config_junos_adapter

    response = {key: value for key, value in result.items() if key not in DEVICE_COUNTS}
    text = result.get("untrusted_device_output")
    if not isinstance(text, str):
        return response
    projection = disclosure_strict.project(core_platform(result["platform"]), "diff", text)
    response["untrusted_device_output"] = projection.text
    missing = None
    if len(projection.text.encode("utf-8")) > min(limit, config_junos_adapter.DIFF_MAX_BYTES):
        response.pop("untrusted_device_output")
        missing = "difference_too_large"
    elif projection.refused is not None:
        # Every line is a marker without its sign: the projected lines do not say what changed.
        response["strict_refused"] = projection.refused
        missing = "difference_unverified"
    else:
        counts = _device_counts(projection)
        changed = bool(counts["added_lines"] or counts["removed_lines"])
        response.update(identical=not changed and not counts["unparsed_lines"],
                        content_changed=changed or bool(counts["unparsed_lines"]), **counts)
    if missing is not None:
        for key in ("identical", "content_changed"):
            response.pop(key, None)
        response.update(comparison_complete=False, missing=[*response.get("missing", ()), missing])
    return response


def _strict_comparison(result: Any, platform: str, refusals: list, limit: int) -> Any:
    if not isinstance(result, dict):
        return result
    stored = result.get("platform") if isinstance(result.get("platform"), str) else platform
    # The changed hidden records are not compared in this mode; the reply has no fields for them.
    response = {key: value for key, value in result.items() if key not in SECRET_FIELDS}
    for name in CAPTURE_FIELDS:
        if isinstance(response.get(name), dict):
            response[name] = {key: value for key, value in response[name].items() if key != "unverified_fields"}
    if stored in JUNOS_PLATFORMS and response.get("origin") == "device":
        response = _device_comparison(response, limit)
    elif refusals:
        if response.get("ok") is True:
            # Hidden lines and values are markers on both sides: equal views do not prove equal configurations.
            response["hidden_lines_compared"] = False
        refused = next((reason for reason in refusals if reason is not None), None)
        if refused is not None:
            response["strict_refused"] = refused
    return {**response, "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": _coverage(stored)}


def config_diff(auth: Any, target: str, platform: str, base_snapshot: str, other_snapshot: str, offset: int = 0,
                limit: int = 48000, secret_offset: int = 0, *, diff: Callable[..., dict] | None = None) -> Any:
    """``config_diff`` in the effective disclosure mode of the target."""
    from . import engine

    diff = diff or engine.config_diff
    arguments = (auth, platform, base_snapshot, other_snapshot, offset, limit, secret_offset)
    if disclosure.mode(target) != disclosure.STRICT:
        return diff(*arguments)
    refusals: list = []
    with configuration.comparison_view(_comparison_view(auth, refusals)):
        result = diff(*arguments)
    return _strict_comparison(result, platform, refusals, limit)


def config_drift(auth: Any, target: str, arguments: dict[str, Any], compare: Callable[..., dict]) -> Any:
    """``config_drift`` in the effective disclosure mode of the target."""
    if disclosure.mode(target) != disclosure.STRICT:
        return compare(auth, arguments)
    refusals: list = []
    with configuration.comparison_view(_comparison_view(auth, refusals)):
        result = compare(auth, arguments)
    return _strict_comparison(result, arguments.get("platform", ""), refusals, arguments.get("limit", 48_000))
