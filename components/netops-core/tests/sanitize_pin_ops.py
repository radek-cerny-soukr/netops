"""Operations of the pinned expectations of the Core home of the Helper redaction rules (disclosure.sanitize_rules,
disclosure.tracked_spans, disclosure.embedded_credentials, plugins.ft.disclosure.sanitize).

``fixtures/sanitize_rules/pins.json`` and ``sanitize_protocol_cases.py`` hold inputs and the outputs of the 1.0.23 functions (taken once from the original
module ``netops_helper.sanitize`` by ``gen_pins.py``). ``run`` applies one operation to a namespace with the 1.0.23
names; ``new_ns`` builds that namespace from the new modules. The original is not imported here.
"""
from __future__ import annotations

import re
from types import SimpleNamespace

from netops_core.disclosure import embedded_credentials, sanitize_rules as rules, tracked_spans as tracked
from netops_core.disclosure.spans import Marked
from netops_core.plugins.ft.disclosure import sanitize as forti
from netops_core.plugins.ft.disclosure.sanitize_forti import LogPatterns

TRACK = "track"


def new_ns():
    """The names of H/sanitize of 1.0.23 as the new modules provide them."""
    ns = SimpleNamespace(**{name: getattr(rules, name) for name in dir(rules)})
    for name in ("Track", "edits", "sub", "replace"):
        setattr(ns, name, getattr(tracked, name))
    ns.Marked = Marked
    for module in (embedded_credentials, forti):
        for name in dir(module):
            if not name.startswith("__") and not hasattr(ns, name):
                setattr(ns, name, getattr(module, name))

    def mask_log_values(text, *patterns):
        # the service of the role (host.sanitize.mask_log_values), written with the pure parts of Core
        for pattern in patterns:
            text = ns.edits(text, [ns._log_value_edit(match, match.lastgroup) for match in pattern.finditer(text)])
        return text

    host = SimpleNamespace(LOG_CLI_VALUE=rules.LOG_CLI_VALUE, LOG_QUOTED=rules.LOG_QUOTED, LOG_VALUE=rules.LOG_VALUE,
                           mask_log_values=mask_log_values)
    patterns = LogPatterns(host)
    ns._mask_log_values = mask_log_values
    ns._forti_enc_probe = lambda match: "1" if forti._forti_enc(match) else "0"
    ns._wtp_probe = lambda match: "1" if forti._wtp_128_length_password_capability(match) else "0"
    ns.pin_log_secrets = lambda output, secrets, known: rules.mask_known_secrets(output, known)
    ns.pin_snmp_spans = lambda value: rules.snmp_line_spans(value, forti.SnmpSections())
    ns.pin_forti_log = lambda platform, output: forti.redact_log(output, platform, sanitize=host, patterns=patterns)
    return ns


def decode(item, ns):
    if isinstance(item, dict):
        if "ref" in item:
            return getattr(ns, item["ref"])
        if "re" in item:
            return re.compile(item["re"], item["flags"])
        if "marked" in item:
            return ns.Marked(item["marked"], [(a, b, ns.Track() if kind == TRACK else kind)
                                              for a, b, kind in item["spans"]])
        return {key: decode(value, ns) for key, value in item.items()}
    if isinstance(item, list):
        return [decode(value, ns) for value in item]
    return item


def encode(item):
    if isinstance(item, re.Match):
        return {"match": list(item.span())}
    if isinstance(item, re.Pattern):
        return {"pattern": item.pattern, "flags": int(item.flags)}
    if isinstance(item, str) and hasattr(item, "spans"):
        return {"marked": str(item), "spans": [[a, b, TRACK if type(kind).__name__ == "Track" else kind]
                                               for a, b, kind in item.spans]}
    if isinstance(item, (list, tuple)):
        return [encode(value) for value in item]
    if isinstance(item, (set, frozenset)):
        return sorted(encode(value) for value in item)
    return item


def run(operation, args, ns):
    """Apply ``operation`` to the decoded ``args``; the result in the encoded (JSON) form."""
    args = decode(args, ns)
    if operation == "call":  # [function name, *arguments]; keyword arguments in a trailing dict {"kw": {...}}
        function, *rest = args
        keywords = rest.pop()["kw"] if rest and isinstance(rest[-1], dict) and "kw" in rest[-1] else {}
        return encode(getattr(ns, function)(*rest, **keywords))
    if operation == "sub":  # pattern, replacement, value
        pattern, replacement, value = args
        return encode(ns.sub(pattern, replacement, value))
    if operation == "mask":  # text, patterns
        text, patterns = args
        flat = [one for item in patterns for one in (item if isinstance(item, tuple) else (item,))]
        return encode(ns._mask_log_values(text, *flat))
    if operation == "log_secrets":
        return encode(ns.pin_log_secrets(*args))
    if operation == "snmp_spans":
        return encode(ns.pin_snmp_spans(*args))
    if operation == "forti_log":
        return encode(ns.pin_forti_log(*args))
    raise ValueError(operation)
