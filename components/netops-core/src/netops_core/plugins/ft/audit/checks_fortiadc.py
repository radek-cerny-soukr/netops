from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import timedelta
from pathlib import Path

from netops_core import jsontext, tested
from netops_core.inputs import InputError, read_regular

# The identity (platform, version, build) the catalog was tested on.  Another
# FortiADC version or build is no scope gate and the rules are evaluated.  Since 1.0.14 no rule reports an
# untested identity; docs/compatibility-boundaries.md describes the tested scope.
TESTED = ("FortiADC-KVM", "7.6.7", "0676")
# Builds on which an export of a profile with read on all nine areas was compared with an administrator export.
FULL_READ_VERIFIED = (TESTED, ("FortiADC-KVM", "7.6.8", "0711"))
TESTED_NAME = "FortiADC"
# A product that is not a FortiADC at all (e.g. a FortiGate identity) stays outside the catalog's scope.
PRODUCT_PREFIX = "FortiADC"
CONTEXT_KEY = "fortiadc_snapshot_context"
MAX_CONTEXT_BYTES = 65536

AREAS = frozenset(
    ("system", "networking", "load-balance", "log", "link-load-balance",
     "global-load-balance", "security", "share-resource", "user")
)
GLOBAL_LIMITATIONS = frozenset(("access-profile-unverified", "vdom-unverified", "requested-section-only"))
VDOM_LIMITATION = "vdom-override-unverified"
# FortiADC filters the rows of `system admin` for an account without is-system-admin (live L1 on 7.6.7):
# the rules that read that table are not evaluated for such an account.
ADMIN_ROWS_LIMITATION = "admin-rows-unverified"
# The collector writes a value it could not classify as a <UNVERIFIED:...> marker in the text. Each
# rule judges the attribute it reads (redacted-or-unverified-value), so these names block no rule.
VALUE_LIMITATIONS = frozenset(("schema-fields-unverified", "formats-not-verified"))
KNOWN_LIMITATIONS = AREAS | GLOBAL_LIMITATIONS | VALUE_LIMITATIONS | {VDOM_LIMITATION, ADMIN_ROWS_LIMITATION}

REASON_NO_CONTEXT = "snapshot-context-missing"
REASON_IDENTITY = "identity-mismatch"
REASON_DEFAULT = "default-undocumented"
REASON_MARKER = "redacted-or-unverified-value"
REASON_SECTION = "section-absent"
CERTIFICATE_AUXILIARY = "fortiadc-certificates"
CERTIFICATE_RULE = "fortiadc.tls.certificate-expiry"
CERTIFICATE_UNAVAILABLE = "certificate-validity-unavailable"
CERTIFICATE_UNVERIFIED = "certificate-inventory-unverified"
CERTIFICATE_WARNING_FIELD = "certificate_expiry_warning_days"
DEFAULT_CERTIFICATE_WARNING_DAYS = 30
MAX_CERTIFICATE_WARNING_DAYS = 3650

_MARKS = ("<REDACTED", "<UNVERIFIED")
_PLAINTEXT_SERVICES = ("http", "telnet")
_LEGACY_TLS = ("sslv3", "tlsv1.0", "tlsv1.1")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_TOKEN = object()
_META_KEYS = frozenset(("version", "sha256", "identity", "configuration_complete", "visibility_limitations"))
_IDENTITY_KEYS = frozenset(("platform", "version", "build"))
_HELPER_REQUIRED = frozenset(("firmware", "configuration_complete", "visibility_limitations"))
_FIRMWARE_KEYS = frozenset(("model", "version", "build"))

_ADMIN = "system admin"
_INTERFACE = "system interface"
_POOL = "load-balance pool"
_SSL_PROFILE = "load-balance client-ssl-profile"
_MEMBERS = "pool_member"
CERTIFICATE_BINDING_FIELDS = ("local-certificate-group", "local-cert-group")
_VDOM = "system vdom"
# Families a live audit reads; their names and read values pass the allow-list of docs/tools.md.
LIVE_FAMILIES = (_ADMIN, _INTERFACE, _VDOM, _POOL, _SSL_PROFILE)
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,63}")
_SAFE_SERVICE = re.compile(r"[a-z0-9-]{1,32}")
_SAFE_TLS = re.compile(r"[a-z0-9.]{1,16}")
_SAFE_SWITCH = frozenset(("enable", "disable"))


class ContextError(ValueError):
    pass


class SnapshotContext:
    __slots__ = ("sha256", "identity", "complete", "limitations", "live", "duplicates")

    def __init__(self, token, sha256, identity, complete, limitations, live=False, duplicates=frozenset()):
        if token is not _TOKEN:
            raise TypeError("a snapshot context is built by build_context only")
        object.__setattr__(self, "sha256", sha256)
        object.__setattr__(self, "identity", identity)
        object.__setattr__(self, "complete", complete)
        object.__setattr__(self, "limitations", limitations)
        object.__setattr__(self, "live", live)
        object.__setattr__(self, "duplicates", frozenset(duplicates))

    def __setattr__(self, name, value):
        raise AttributeError("a snapshot context is read-only")

    def __repr__(self):
        return "SnapshotContext(live=%r, complete=%r)" % (self.live, self.complete)


def _text(value, what):
    if not isinstance(value, str) or not 1 <= len(value) <= 64 or not value.isprintable():
        raise ContextError("%s must be a short printable string" % what)
    return value


def build_context(meta, text_sha256):
    if not isinstance(text_sha256, str) or not _SHA256.fullmatch(text_sha256):
        raise ContextError("the digest of the loaded snapshot is not a sha256")
    if not isinstance(meta, dict) or set(meta) != _META_KEYS:
        raise ContextError("snapshot metadata must carry exactly: " + ", ".join(sorted(_META_KEYS)))
    if type(meta["version"]) is not int or meta["version"] != 1:
        raise ContextError("snapshot metadata version must be 1")
    if meta["sha256"] != text_sha256:
        raise ContextError("snapshot metadata belongs to another snapshot")
    identity = meta["identity"]
    if not isinstance(identity, dict) or set(identity) != _IDENTITY_KEYS:
        raise ContextError("identity must carry exactly: " + ", ".join(sorted(_IDENTITY_KEYS)))
    measured = tuple(_text(identity[name], "identity " + name) for name in ("platform", "version", "build"))
    complete, limits = meta["configuration_complete"], meta["visibility_limitations"]
    if type(complete) is not bool:
        raise ContextError("configuration_complete must be a boolean")
    if not isinstance(limits, list) or len(limits) > len(KNOWN_LIMITATIONS):
        raise ContextError("visibility_limitations must be a list")
    if any(not isinstance(item, str) or item not in KNOWN_LIMITATIONS for item in limits) or len(set(limits)) != len(limits):
        raise ContextError("visibility_limitations holds an unknown or repeated name")
    if complete == bool(limits):
        raise ContextError("configuration_complete contradicts visibility_limitations")
    return SnapshotContext(_TOKEN, text_sha256, measured, complete, frozenset(limits))


def build_live_context(identity, limitations, text_sha256, duplicates=frozenset()):
    """The context of a live collection: the same validation as --snapshot-meta, marked live.

    ``duplicates`` names the top-level families in which the export repeated a block, an entry or an
    attribute; a live rule never reads such a family (the parser would merge the repetitions).
    """
    platform, version, build = identity
    meta = {
        "version": 1,
        "sha256": text_sha256,
        "identity": {"platform": platform, "version": version, "build": build},
        "configuration_complete": not limitations,
        "visibility_limitations": sorted(limitations),
    }
    base = build_context(meta, text_sha256)
    if not isinstance(duplicates, (set, frozenset)) or any(not isinstance(item, str) for item in duplicates):
        raise ContextError("duplicates must be a set of family names")
    return SnapshotContext(_TOKEN, base.sha256, base.identity, base.complete, base.limitations, True, duplicates)


def object_id(family, name):
    """A stable identifier for a configured name in live output; the name itself never leaves the process."""
    digest = hashlib.sha256(("%s\0%s" % (family, name)).encode("utf-8", "surrogatepass")).hexdigest()
    return "id-" + digest[:16]


def _trusted_networks(values):
    """Return canonical networks, or None for an unverified list."""
    networks = []
    items = iter(values)
    for item in items:
        if "%" in item:
            return None
        try:
            if "/" not in item:
                mask = next(items, "")
                item = "%s/%s" % (ipaddress.IPv4Address(item), ipaddress.IPv4Address(mask))
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            return None
    return tuple(networks)


def from_helper_metadata(helper, text_sha256):
    if not isinstance(helper, dict) or not _HELPER_REQUIRED <= set(helper):
        raise ContextError("helper metadata must carry: " + ", ".join(sorted(_HELPER_REQUIRED)))
    firmware = helper["firmware"]
    if not isinstance(firmware, dict) or set(firmware) != _FIRMWARE_KEYS:
        raise ContextError("helper firmware must carry exactly: " + ", ".join(sorted(_FIRMWARE_KEYS)))
    for key in ("content_sha256", "snapshot_sha256"):
        if key in helper and helper[key] != text_sha256:
            raise ContextError("snapshot metadata belongs to another snapshot")
    return {
        "version": 1,
        "sha256": text_sha256,
        "identity": {"platform": firmware["model"], "version": firmware["version"], "build": firmware["build"]},
        "configuration_complete": helper["configuration_complete"],
        "visibility_limitations": helper["visibility_limitations"],
    }


def load_context(path, text_sha256):
    try:
        meta = jsontext.parse(read_regular(path, MAX_CONTEXT_BYTES))
    except OSError as error:
        raise ContextError("snapshot metadata cannot be read: %s" % (error.strerror or type(error).__name__)) from None
    except InputError as error:
        raise ContextError("snapshot metadata cannot be read: %s" % error) from None
    except jsontext.JsonRefused as error:
        raise ContextError("snapshot metadata cannot be read: the file %s" % error.why) from None
    if not isinstance(meta, dict):
        raise ContextError("snapshot metadata must be a JSON object")
    if "firmware" in meta:
        meta = from_helper_metadata(meta, text_sha256)
    return build_context(meta, text_sha256)


def attach(policy, context):
    result = {key: value for key, value in (policy or {}).items() if key != CONTEXT_KEY}
    if context is not None:
        if not isinstance(context, SnapshotContext):
            raise TypeError("context must come from build_context")
        result[CONTEXT_KEY] = context
    return result


def _context(policy):
    value = policy.get(CONTEXT_KEY) if isinstance(policy, dict) else None
    return value if isinstance(value, SnapshotContext) else None


def _marked(values):
    return any(item.startswith(_MARKS) for item in values)


def _entries(tree, name):
    section = tree.section(name)
    return None if section is None else section.entries


def _version_reason(context):
    """The scope reason that keeps every rule from being evaluated, None when the identity is usable.

    No metadata: snapshot-context-missing.  A platform that is not a FortiADC: identity-mismatch (another
    product, not another version).  Another FortiADC model, version or build is usable: the rules run and
    no finding reports the identity.
    """
    if context is None:
        return REASON_NO_CONTEXT
    return None if context.identity[0].startswith(PRODUCT_PREFIX) else REASON_IDENTITY


def firmware_support(context):
    """The firmware_support structure (netops_core.tested) of a snapshot context against the tested identity."""
    platform, version, build = context.identity
    if context.live and platform != TESTED[0]:
        platform = TESTED_NAME
    return tested.support(TESTED_NAME, version + " build " + build, [(TESTED[0], TESTED[1] + " build " + TESTED[2])],
                          model=platform, function="the FortiADC audit catalog")


def fortiadc_unsupported_version(tree, policy=None):
    context = _context(policy)
    reason = _version_reason(context)
    if reason is None:
        return
    platform, version, build = context.identity if context is not None else ("", "", "")
    yield {
        "object_key": "identity",
        "section": "identity",
        "line": 0,
        "evidence": {"reason": reason, "platform": platform, "version": version, "build": build},
    }


def fortiadc_vdom_unsupported(tree, policy=None):
    context = _context(policy)
    reason, count, line = None, 0, 0
    for name in ("vdom", "global"):
        section = tree.section(name)
        if section is not None:
            reason, count, line = "vdom-section", len(section.entries), section.line
            break
    else:
        vdoms = _entries(tree, "system vdom")
        if vdoms is not None and len(vdoms) > 1:
            reason, count, line = "multiple-vdoms", len(vdoms), tree.section("system vdom").line
        elif context is not None and VDOM_LIMITATION in context.limitations:
            reason = VDOM_LIMITATION
    if reason is not None:
        yield {"object_key": "vdom", "section": "vdom", "line": line, "evidence": {"reason": reason, "vdoms": count}}


def _blocked(context, areas):
    if context.complete:
        return None
    for name in sorted(context.limitations):
        if name in GLOBAL_LIMITATIONS or name == VDOM_LIMITATION or name in areas:
            return "visibility:" + name
    return None


def _probe(areas, hits, undetermined, live_format=None):
    def status(tree, policy=None):
        from netops_core.rules import EVALUATED, NOT_EVALUATED

        context = _context(policy)
        reason = _version_reason(context)
        if reason is not None:
            return NOT_EVALUATED, reason
        if context.live:
            # A live read proves nothing outside the account's visible areas, even with a finding,
            # and reads only values that pass the allow-list of its families.
            reason = _blocked(context, areas) or (live_format(tree, context) if live_format else None)
            if reason:
                return NOT_EVALUATED, reason
            reason = undetermined(tree) or _live_absent(tree, areas)
            return (NOT_EVALUATED, reason) if reason else (EVALUATED, "")
        if any(True for _ in hits(tree)):
            return EVALUATED, ""
        reason = _blocked(context, areas) or undetermined(tree)
        return (NOT_EVALUATED, reason) if reason else (EVALUATED, "")
    return status


def _live_absent(tree, areas):
    # A live export of shape A carries load-balance pool and client-ssl-profile even when empty;
    # an absent family is not evidence of an empty one.
    if "load-balance" in areas:
        for family in (_POOL, _SSL_PROFILE):
            if tree.section(family) is None:
                return REASON_SECTION
    return None


def _live_format_gap(tree, context, family, attributes):
    """redacted-or-unverified-value when a read family repeats or holds a value outside the allow-list."""
    if family in context.duplicates:
        return REASON_MARKER
    entries = _entries(tree, family)
    for name, node in (entries or {}).items():
        if not SAFE_NAME.fullmatch(name):
            return REASON_MARKER
        for attribute, allowed in attributes:
            attr = node.attrs.get(attribute)
            if attr is None or attr.unset:
                continue
            if not allowed(attr.values):
                return REASON_MARKER
    return None


def _formats(family, *attributes):
    return lambda tree, context: _live_format_gap(tree, context, family, attributes)


def _tokens(pattern):
    return lambda values: bool(values) and all(pattern.fullmatch(item) for item in values)


def _live_hit(hit, family):
    """Live output keeps only identifiers, catalog values and verified network data."""
    path = hit["object_key"].split("/")
    name = path[1] if len(path) > 1 else ""
    key = "%s/%s" % (family, object_id(family, name))
    if len(path) > 2:
        key += "/" + path[2]
    evidence = {}
    for label, value in hit.get("evidence", {}).items():
        if label in ("admin", "interface", "profile", "pool"):
            evidence[label] = object_id(family, name)
        else:
            evidence[label] = value
    return {**hit, "object_key": key, "identity_key": hit["object_key"], "evidence": evidence}


def _attribute_gap(tree, section, attribute, unset_is_empty=False):
    entries = _entries(tree, section)
    if entries is None:
        return REASON_SECTION if section in (_ADMIN, _INTERFACE) else None
    for node in entries.values():
        values = node.values(attribute)
        if _marked(values) or _marked((node.path[-1],)):
            return REASON_MARKER
        if not values and not (unset_is_empty and _explicitly_unset(node, attribute)):
            return REASON_DEFAULT
    return None


def _explicitly_unset(node, attribute):
    # The export with defaults writes `unset allowaccess` for an interface without any
    # administrative service: an empty list stated by the device, not an undocumented default.
    attr = node.attrs.get(attribute)
    return attr is not None and attr.unset


def _trusted_hosts_hits(tree):
    for name, node in (_entries(tree, _ADMIN) or {}).items():
        networks = _trusted_networks(node.values("trusted-hosts"))
        opened = sorted({str(network) for network in networks or () if network.prefixlen == 0})
        if opened:
            yield {
                "object_key": "/".join(node.path),
                "section": _ADMIN,
                "line": node.line_of("trusted-hosts"),
                "evidence": {"admin": name, "trusted_hosts": " ".join(opened)},
            }


def _plaintext_hits(tree):
    for name, node in (_entries(tree, _INTERFACE) or {}).items():
        values = node.values("allowaccess")
        if _marked(values):
            continue
        for service in _PLAINTEXT_SERVICES:
            if service in values:
                yield {
                    "object_key": "%s/%s" % ("/".join(node.path), service),
                    "section": _INTERFACE,
                    "line": node.line_of("allowaccess"),
                    "evidence": {"interface": name, "service": service},
                }


def _legacy_tls_hits(tree):
    for name, node in (_entries(tree, _SSL_PROFILE) or {}).items():
        values = node.values("ssl-allowed-versions")
        found = sorted(item for item in values if item in _LEGACY_TLS)
        if found and not _marked(values):
            yield {
                "object_key": "/".join(node.path),
                "section": _SSL_PROFILE,
                "line": node.line_of("ssl-allowed-versions"),
                "evidence": {"profile": name, "versions": " ".join(found)},
            }


def _no_health_check_hits(tree):
    for name, node in (_entries(tree, _POOL) or {}).items():
        if node.values("health-check-ctrl") == ("disable",):
            yield {
                "object_key": "/".join(node.path),
                "section": _POOL,
                "line": node.line_of("health-check-ctrl"),
                "evidence": {"pool": name},
            }


def _single_member_hits(tree):
    for name, node in (_entries(tree, _POOL) or {}).items():
        members = node.section(_MEMBERS)
        if members is not None and len(members.entries) == 1:
            yield {
                "object_key": "/".join(node.path),
                "section": _POOL,
                "line": members.line,
                "evidence": {"pool": name},
            }


def _single_member_gap(tree):
    for node in (_entries(tree, _POOL) or {}).values():
        if _marked((node.path[-1],)):
            return REASON_MARKER
    return None


_CONTEXTUAL = []


def _contextual(name, hits, areas, undetermined, family, live_format):
    def evaluate(tree, policy=None):
        context = _context(policy)
        if context is not None and context.live:
            for hit in hits(tree):
                yield _live_hit(hit, family)
            return
        yield from hits(tree)
    evaluate.__name__ = name
    _CONTEXTUAL.append((evaluate, _probe(areas, hits, undetermined, live_format)))
    globals()[name] = evaluate


_contextual("fortiadc_trusted_hosts_open", _trusted_hosts_hits, frozenset(("system", ADMIN_ROWS_LIMITATION)),
            lambda tree: _attribute_gap(tree, _ADMIN, "trusted-hosts"),
            _ADMIN, _formats(_ADMIN, ("trusted-hosts", _trusted_networks)))
_contextual("fortiadc_plaintext_admin_access", _plaintext_hits, frozenset(("system", "networking")),
            lambda tree: _attribute_gap(tree, _INTERFACE, "allowaccess", unset_is_empty=True),
            _INTERFACE, _formats(_INTERFACE, ("allowaccess", _tokens(_SAFE_SERVICE))))
_contextual("fortiadc_legacy_tls_versions", _legacy_tls_hits, frozenset(("load-balance",)),
            lambda tree: _attribute_gap(tree, _SSL_PROFILE, "ssl-allowed-versions"),
            _SSL_PROFILE, _formats(_SSL_PROFILE, ("ssl-allowed-versions", _tokens(_SAFE_TLS))))
_contextual("fortiadc_pool_no_health_check", _no_health_check_hits, frozenset(("load-balance",)),
            lambda tree: _attribute_gap(tree, _POOL, "health-check-ctrl"),
            _POOL, _formats(_POOL, ("health-check-ctrl", lambda values: tuple(values) in (("enable",), ("disable",)))))
def _live_member_gap(tree, context):
    reason = _live_format_gap(tree, context, _POOL, ())
    if reason:
        return reason
    if any(node.section(_MEMBERS) is None for node in (_entries(tree, _POOL) or {}).values()):
        return REASON_SECTION
    return None


_contextual("fortiadc_pool_single_member", _single_member_hits, frozenset(("load-balance",)),
            _single_member_gap, _POOL, _live_member_gap)


REASON_FACTORY = "factory-provenance-unproven"
FACTORY_RULE = "fortiadc.tls.factory-certificate"


def inherent_gap(rule, reason):
    # Only the factory certificate provenance cannot be learned from any export;
    # every visibility gap follows from the collector's access profile.
    return rule == FACTORY_RULE and (reason == REASON_FACTORY or reason.startswith(REASON_FACTORY + ":"))


_MAX_BINDINGS = 8


def _certificate_bindings(tree):
    for name, node in (_entries(tree, _SSL_PROFILE) or {}).items():
        group = node.value("local-cert-group")
        if group:
            yield "%s=%s" % (name, group)


def _live_certificate_bindings(tree):
    bindings = []
    for name, node in sorted((_entries(tree, _SSL_PROFILE) or {}).items()):
        fields = [node.attrs[field] for field in CERTIFICATE_BINDING_FIELDS if field in node.attrs]
        if not fields and node.values("forward-proxy") == ("enable",):
            # A forward-proxy profile uses a signing CA instead of a local certificate group.
            continue
        if len(fields) != 1:
            return None
        attr = fields[0]
        if attr.unset or attr.values == ("",):
            continue
        if len(attr.values) != 1 or not SAFE_NAME.fullmatch(attr.values[0]):
            return None
        bindings.append("%s=%s" % (object_id(_SSL_PROFILE, name), object_id("local-cert-group", attr.values[0])))
    return bindings


def _factory_hits(tree):
    return iter(())


def _factory_status(tree, policy=None):
    from netops_core.rules import NOT_EVALUATED

    context = _context(policy)
    reason = _version_reason(context)
    if reason is not None:
        return NOT_EVALUATED, reason
    if context.live:
        # The inherent reason is kept for a verified input: visible area, allowed names, no repetition.
        reason = (_blocked(context, frozenset(("load-balance",)))
                  or _live_format_gap(tree, context, _SSL_PROFILE, ())
                  or _live_absent(tree, frozenset(("load-balance",))))
        if reason:
            return NOT_EVALUATED, reason
        bindings = _live_certificate_bindings(tree)
        if bindings is None:
            return NOT_EVALUATED, REASON_MARKER
    else:
        bindings = list(_certificate_bindings(tree))
    shown = ",".join(bindings[:_MAX_BINDINGS])[:200]
    return NOT_EVALUATED, REASON_FACTORY + (":" + shown if shown else "")


def fortiadc_factory_certificate(tree, policy=None):
    return _factory_hits(tree)


def _expiry_status(tree, context):
    from netops_core.rules import EVALUATED, NOT_EVALUATED

    snapshot = context.snapshot
    observation = snapshot.auxiliary if snapshot is not None else {}
    if CERTIFICATE_AUXILIARY not in observation:
        return NOT_EVALUATED, CERTIFICATE_UNAVAILABLE
    if observation[CERTIFICATE_AUXILIARY] is None:
        return NOT_EVALUATED, CERTIFICATE_UNVERIFIED
    return EVALUATED, ""


def fortiadc_certificate_expiry(tree, context):
    observed_at, rows = context.snapshot.auxiliary[CERTIFICATE_AUXILIARY]
    days = (context.management_policy or {}).get(CERTIFICATE_WARNING_FIELD, DEFAULT_CERTIFICATE_WARNING_DAYS)
    window = timedelta(days=days)
    for certificate in rows:
        remaining = certificate.expires - observed_at
        if remaining > window:
            continue
        family = "certificate " + certificate.kind
        identifier = object_id(family, certificate.name)
        bindings = sorted("%s/%s" % (kind, object_id(kind, name)) for kind, name in certificate.bindings)
        yield {
            "object_key": "%s/%s" % (family, identifier),
            "section": "system certificate",
            "line": 0,
            "evidence": {
                "kind": certificate.kind,
                "expires_at": certificate.expires.isoformat(),
                "expired": remaining <= timedelta(0),
                "warning_days": days,
                "bindings": ",".join(bindings[:_MAX_BINDINGS]),
                "binding_count": len(bindings),
            },
        }


def catalog():
    from netops_core.rules import Catalog

    return Catalog(Path(__file__).parent / "catalog" / "fortiadc.json", legacy=True, inherent_gap=inherent_gap)


def checks():
    """Build the contribution when the host assembles its rule engine."""
    from netops_core.rules import Check

    return (
        Check("fortiadc_unsupported_version", fortiadc_unsupported_version, contextual=True),
        Check("fortiadc_vdom_unsupported", fortiadc_vdom_unsupported, contextual=True),
        *(Check(fn.__name__, fn, contextual=True, status=status) for fn, status in _CONTEXTUAL),
        Check("fortiadc_factory_certificate", fortiadc_factory_certificate, contextual=True, status=_factory_status),
        Check("fortiadc_certificate_expiry", fortiadc_certificate_expiry, audit_context=True,
              status=_expiry_status, offline_scope=lambda _tree: True),
    )
