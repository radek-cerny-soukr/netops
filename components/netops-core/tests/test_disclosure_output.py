"""The Core disclosure package (1.0.24): boundary, parity with the released redaction and a synthetic secret in every
channel.

netops_core.disclosure.spans and netops_core.disclosure.redaction carry the logic of netops.redaction_spans and
netops.redaction of 1.0.23, netops_core.disclosure.public the shared part of netops_admin.public_output. Until the
integrators switch the callers, both homes exist; every test here compares them over the same inputs, and the secret
tests run over the new module and over the existing path.
"""
from __future__ import annotations

import ast
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from disclosure_modules import OUTPUT_MODULES

import netops.redaction as gateway_redaction
import netops.redaction_spans as gateway_spans
from netops_admin import public_output as admin_public
from netops_core.disclosure import public as core_public
from netops_core.disclosure import redaction as core_redaction
from netops_core.disclosure import spans as core_spans

CORE = Path(__file__).resolve().parents[1]
REPO = CORE.parents[1]
PACKAGE = CORE / "src" / "netops_core" / "disclosure"
ROLES = ("netops_helper", "netops_auditor", "netops_admin")

GATE_SPEC = importlib.util.spec_from_file_location("core_check_gates_disclosure",
                                                    Path(__file__).with_name("support") / "check_gates.py")
gates = importlib.util.module_from_spec(GATE_SPEC)
GATE_SPEC.loader.exec_module(gates)

# (redaction, spans) of the existing path (gateway) and of the new module (Core)
HOMES = {"gateway": (gateway_redaction, gateway_spans), "core": (core_redaction, core_spans)}


# --- boundary --------------------------------------------------------------------------------------------------------

def test_core_gate_passes_with_the_disclosure_package():
    from test_role_boundaries import REVIEWED_COPIES

    # The boundary tests pin the raw findings. The combined gate filters these exact EOS pairs.
    assert gates.REVIEWED_COPIES == REVIEWED_COPIES
    results = gates.check(CORE)
    assert {"core_stdlib", "roles", "runtime"} <= results.keys()
    assert not any(results.values()), results


def test_disclosure_imports_only_the_standard_library_and_core():
    allowed = set(sys.stdlib_module_names) | {"netops_core"}
    for module in OUTPUT_MODULES:
        path = PACKAGE / (module + ".py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level:
                names = [(node.module or "").split(".")[0]]
            else:
                continue
            assert set(names) <= allowed, (path.name, node.lineno, names)


def test_loading_the_package_loads_no_role_and_no_gateway_module():
    # A fresh interpreter: what the Core modules load themselves (netops_core/__init__ reads netops.__version__ only).
    code = ("import sys, netops_core.disclosure.redaction, netops_core.disclosure.public, netops_core.disclosure.spans\n"
            "print('\\n'.join(sorted(sys.modules)))")
    environment = dict(os.environ, PYTHONPATH=os.pathsep.join(path for path in sys.path if path))
    loaded = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, check=True,
                            env=environment, timeout=60).stdout.split()
    assert [name for name in loaded if name.split(".")[0] in ROLES] == []
    assert [name for name in loaded if name.startswith("netops.")] == []


def test_core_redaction_uses_its_own_markers():
    assert core_redaction.edits is core_spans.edits and core_redaction.sub is core_spans.sub
    assert core_redaction.loads is core_spans.loads and core_redaction.dumps is core_spans.dumps
    assert core_redaction.credential_attributes.__name__ == "netops_core.credential_attributes"


# --- parity with 1.0.23 ---------------------------------------------------------------------------------------------

def _body(path):
    """The module without its docstring and its imports, as an AST dump (the logic that was carried over)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    body = [node for node in tree.body
            if not isinstance(node, (ast.Import, ast.ImportFrom))
            and not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                     and isinstance(node.value.value, str))]
    return [ast.dump(node) for node in body]


def test_carried_logic_is_that_of_the_released_module():
    assert _body(PACKAGE / "redaction.py") == _body(REPO / "src/netops/redaction.py")


def test_spans_keep_the_released_implementation_and_gateway_exports():
    # 1.0.23 src/netops/redaction_spans.py from the first import through EOF, including imports.
    source = (PACKAGE / "spans.py").read_text(encoding="utf-8")
    body = source[source.index("from __future__"):]
    assert sha256(body.encode()).hexdigest() == "de927f5c266bb3333a42352b968e5435c8e5f46794060ca4a22aa7cc277fbedb"
    for name in ("_JSON_STRING", "Marked", "_boundaries", "_touching", "dumps", "edits", "loads", "mask", "replace",
                 "sub"):
        assert getattr(gateway_spans, name) is getattr(core_spans, name)


def test_imports_name_the_same_objects():
    for name in ("edits", "sub", "replace", "loads", "dumps", "_JSON_STRING", "_boundaries"):
        assert getattr(core_redaction, name) is getattr(core_spans, name)
    for name in ("CREDENTIAL_HEADS", "PLACEHOLDER_STARTS", "SECRET_VALUE_LABELS", "WEBHOOK_PATH_SECRETS",
                 "WEBHOOK_PATH_WORDS", "labeled_redaction_spans"):
        assert getattr(core_redaction, name) is getattr(gateway_redaction, name)
    assert core_redaction.credential_attributes is gateway_redaction.credential_attributes


def _probe_text(node, constants):
    """Resolve the string expressions used to split probes, without running test code."""
    match node:
        case ast.Constant(value=str(text)):
            return text
        case ast.Name(id=name):
            return constants.get(name)
        case ast.FormattedValue(value=value, conversion=-1, format_spec=None):
            return _probe_text(value, constants)
        case ast.JoinedStr(values=parts):
            pass
        case ast.BinOp(left=left, op=ast.Add(), right=right):
            parts = (left, right)
        case ast.Call(func=ast.Attribute(value=ast.Constant(value=""), attr="join"),
                      args=[ast.List(elts=parts) | ast.Tuple(elts=parts)], keywords=[]):
            pass
        case _:
            return None
    texts = [_probe_text(part, constants) for part in parts]
    return None if None in texts else "".join(texts)


def _corpus_strings():
    """String literals and complete split probes from redaction tests, plus small Core and Helper fixtures."""
    strings = set()
    sources = [*sorted((REPO / "tests" / "v1").glob("test_*redaction*.py")),
               REPO / "tests" / "v1" / "test_psk_occurrence_labels.py",
               REPO / "tests" / "v1" / "fixtures" / "redaction_1_0_8.py",
               CORE / "tests" / "test_credential_attributes.py",
               CORE / "tests" / "test_secret_classes.py"]
    for path in sources:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        constants = {}
        for statement in tree.body:
            match statement:
                case ast.Assign(targets=[ast.Name(id=name)], value=value) if name.isupper():
                    constants[name] = _probe_text(value, constants)
        # Walk the children too, keeping the original literals even in dynamic expressions.
        for node in ast.walk(tree):
            if text := _probe_text(node, constants):
                strings.add(text)
    tests = sorted(strings)
    fixtures = []
    for root in (CORE / "tests" / "fixtures", REPO / "components" / "netops-helper" / "tests" / "fixtures"):
        for path in sorted(root.rglob("*")):
            if path.suffix in (".out", ".txt", ".json") and path.is_file() and path.stat().st_size <= 65536:
                fixtures.append(path.read_text(encoding="utf-8", errors="replace"))
    return tests, fixtures


TEST_STRINGS, FIXTURE_TEXTS = _corpus_strings()


def _shape(value):
    """A comparable form of a redaction result: the class of a marked string and its ranges are part of it."""
    if isinstance(value, (gateway_spans.Marked, core_spans.Marked)):
        return ("marked", str(value), value.spans)
    if isinstance(value, (gateway_redaction.Pairs, core_redaction.Pairs)):
        return ("pairs", [(_shape(key), _shape(part)) for key, part in value])
    if isinstance(value, dict):
        return ("dict", [(_shape(key), _shape(part)) for key, part in value.items()])
    if isinstance(value, list):
        return ("list", [_shape(part) for part in value])
    if isinstance(value, tuple):
        return ("tuple", [_shape(part) for part in value])
    return (type(value).__name__, value)


def _known(text):
    """A known secret taken from the text (the caller's vault values reach redact the same way)."""
    return (text[len(text) // 3:len(text) // 3 + 6],) if len(text) >= 18 else ()


def _results(home, text):
    redaction, spans = HOMES[home]
    results = [
        redaction.redact(text),
        redaction.redact({"output": text, "password": text, "rows": [text, 1, None]}),
        redaction.redact({"output": text}, _known(text)),
        redaction.redact_common_secret_forms(text),
        redaction.redact_secret_class_values(text),
        redaction.redact_secret_class_values(text, "<redacted-secret>"),
        redaction.mask_credential_attribute_values(text),
        redaction.strip_format_controls(text),
        redaction.has_candidate(text),
        redaction.private_keys(text),
        redaction.json_envelope(text),
        redaction.placeholder_paths({"output": text, "nested": [text]}),
        redaction.terminal_safe({"output": text}),
    ]
    for pattern in redaction.COMMON_SECRET_FORMS:
        results.append(redaction.common_secret_form_redaction_spans(text, pattern))
    return [_shape(result) for result in results]


def _marked(home, text):
    """``text`` with ranges at fixed places (every 23rd character, seven long; every third a community)."""
    spans = [(start, min(start + 7, len(text)), "community" if index % 3 == 0 else None)
             for index, start in enumerate(range(0, len(text), 23))]
    return HOMES[home][1].Marked(text, spans)


def _marked_results(home, text):
    redaction, spans = HOMES[home]
    value = _marked(home, text)
    redacted, paths = redaction.redact({"output": value, "embedded": spans.dumps({"text": value})}, _known(text))
    return [_shape((redacted, paths)), spans.mask(redacted["output"]), spans.mask(redacted["embedded"]),
            _shape(spans.edits(value, [(0, min(3, len(text)), "[X]")])), spans.mask(value)]


def _outcome(results, home, text):
    try:
        return results(home, text)
    except Exception as error:  # the same refusal is part of the same behaviour
        return ("raised", type(error).__name__, str(error))


def _compare(texts, results):
    mismatches = [index for index, text in enumerate(texts)
                  if _outcome(results, "gateway", text) != _outcome(results, "core", text)]
    assert mismatches == [], "%d of %d inputs differ, first %r" % (len(mismatches), len(texts),
                                                                   texts[mismatches[0]][:200])


def test_corpus_is_not_empty():
    assert len(TEST_STRINGS) > 200 and len(FIXTURE_TEXTS) > 500


def test_corpus_includes_complete_split_probes():
    probes = {
        "PEM header": "-----BEGIN" + " RSA PRIVATE KEY-----",
        "token prefix": "ghp" + "_",
        "embedded prefix": "https://" + "ghp" + "_TOKEN:x-oauth-basic@github.com/org/repo",
    }
    assert [name for name, value in probes.items() if value not in TEST_STRINGS] == []


def test_same_results_as_the_released_redaction_for_the_test_strings():
    _compare(TEST_STRINGS, _results)


def test_same_results_as_the_released_redaction_for_the_fixtures():
    _compare(FIXTURE_TEXTS, _results)


def test_same_marked_ranges_as_the_released_redaction():
    texts = [text for text in TEST_STRINGS if text.strip()] + [text[:4096] for text in FIXTURE_TEXTS[::7]]
    _compare(texts, _marked_results)


def test_same_constants_as_the_released_redaction():
    def plain(value):
        if hasattr(value, "pattern") and hasattr(value, "flags"):
            return ("re", value.pattern, value.flags)
        if isinstance(value, (tuple, list)):
            return [plain(part) for part in value]
        if isinstance(value, (frozenset, set)):
            return sorted(value)
        return value
    def constants(module):
        return sorted(name for name, value in vars(module).items()
                      if name.lstrip("_")[:1].isupper() and not isinstance(value, type) and not callable(value))
    names = constants(gateway_redaction)
    assert names == constants(core_redaction)
    assert len(names) > 30
    for name in names:
        assert plain(getattr(core_redaction, name)) == plain(getattr(gateway_redaction, name)), name


def _documents():
    for text in TEST_STRINGS[::3]:
        yield {"routing_key": text, "service-key": [text], "Activation_Code": (text,), "note": text,
               "nested": {"service_key": "", "routing_key": "<redacted-secret>", "rows": [text, 7, None, ("x", text)]}}
    yield {"routing_key": "<vault-secret:pager>", "service_key": 5, "activation-code": None}


def test_public_projection_is_that_of_admin():
    for document in _documents():
        assert _shape(core_public.project(document, admin_public.SECRET)) == _shape(admin_public.project(document))
    for text in TEST_STRINGS[::5]:
        assert core_public.public_text(text, admin_public.SECRET) == admin_public.public_text(text)
        assert core_public.public_value({"x": text}, admin_public.SECRET) == admin_public.public_value({"x": text})


# --- a synthetic secret in every channel (§83) --------------------------------------------------------------------

# A synthetic value: no device, vault or lab holds it. It has digits, a change of case and a dash, the look of a
# credential that the bare-value rules require.
SYNTHETIC = "Qz9xSynthVal-7wK2pL"
HOSTNAME = "edge-sw1"
ADDRESS = "192.0.2.10"


def _leaks(text, secret=SYNTHETIC):
    """Whether any four characters of ``secret`` in a row stand in ``text`` (also a cut value)."""
    return any(secret[index:index + 4] in text for index in range(len(secret) - 3))


@pytest.fixture(params=sorted(HOMES))
def home(request):
    return HOMES[request.param]


def test_synthetic_secret_is_absent_from_the_output(home):
    redaction, _ = home
    result = {
        "content": [{"type": "text", "text": f"hostname {HOSTNAME}\nsnmp-server community {SYNTHETIC} RO\n"
                                             f"username admin secret 5 {SYNTHETIC}\nip address {ADDRESS}\n"}],
        "structuredContent": {"password": SYNTHETIC, "rows": [{"name": "uplink", "psksecret": SYNTHETIC}],
                              "raw": f"config system admin\n    edit admin\n        set password ENC {SYNTHETIC}\n"
                                     "    next\nend",
                              "json": json.dumps({"token": SYNTHETIC, "peer": ADDRESS})},
    }
    cleaned, paths = redaction.redact(result)
    published = json.dumps(cleaned)
    assert not _leaks(published) and not _leaks(json.dumps(paths))
    # the network facts stay (§83): only the value of the secret is hidden
    assert HOSTNAME in published and ADDRESS in published and "snmp-server community" in published
    assert ["structuredContent", "password"] in paths


def test_synthetic_secret_is_absent_from_an_error(home):
    redaction, _ = home
    error = {"error": {"code": -32603, "message": f"login rejected: password={SYNTHETIC}",
                       "data": {"detail": f"token: {SYNTHETIC}", "cause": repr(RuntimeError(f"secret {SYNTHETIC}"))}}}
    cleaned, paths = redaction.redact(error)
    assert not _leaks(json.dumps(cleaned)) and paths
    # an unlabeled value of the vault: the caller passes it as a known secret
    message = str(ConnectionError(f"connection to {ADDRESS} failed after sending {SYNTHETIC}"))
    cleaned, _ = redaction.redact({"error": message}, (SYNTHETIC,))
    assert not _leaks(json.dumps(cleaned)) and ADDRESS in cleaned["error"]


def test_synthetic_secret_is_absent_from_an_audit_record(home):
    # The shape of netops.audit.Audit.record: the decoded request and the metadata through redact with the secrets
    # of the process, then the event with the redaction paths.
    redaction, _ = home
    request = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
        "name": "ssh_read", "arguments": {"target": HOSTNAME, "password": SYNTHETIC, "note": f"secret {SYNTHETIC}"}}})
    metadata = {"tool": "ssh_read", "detail": f"Authorization: Bearer {SYNTHETIC}",
                "body": '{"password": "%s' % SYNTHETIC}
    sanitized, paths = redaction.redact({"payload": json.loads(request), "metadata": metadata}, (SYNTHETIC,))
    event = {"direction": "request", "payload": sanitized["payload"], "redaction": {"paths": paths},
             **sanitized["metadata"]}
    assert not _leaks(json.dumps(event))
    assert ["payload", "params", "arguments", "password"] in paths and HOSTNAME in json.dumps(event)


@pytest.mark.parametrize("form", [
    "password={}",
    "set password ENC {}",
    "snmp-server community {} RO",
    "username admin secret 5 {}",
    "token: {}",
    '{{"output": "line 1\\npassword={}\\nline 3"}}',
])
def test_synthetic_secret_is_absent_from_a_cut_response(home, form):
    # A page of a paged read can end inside the value: every cut from the first character of the value on.
    redaction, _ = home
    full = form.format(SYNTHETIC)
    start = full.index(SYNTHETIC)
    for cut in range(start + 4, len(full) + 1):
        cleaned, _ = redaction.redact({"output": f"{HOSTNAME} log\n" + full[:cut]})
        assert not _leaks(cleaned["output"]), cut
        assert cleaned["output"].startswith(f"{HOSTNAME} log\n")


def test_synthetic_secret_is_absent_from_a_tracked_range(home):
    # The Helper verification: a value that the Helper marked stays hidden through every later substitution.
    redaction, spans = home
    text = f"hostname {HOSTNAME}\nbanner {SYNTHETIC}\npassword=other"
    start = text.index(SYNTHETIC)
    value = spans.Marked(text, [(start, start + len(SYNTHETIC))])
    cleaned, _ = redaction.redact({"output": value})
    shown = spans.mask(cleaned["output"])
    assert not _leaks(shown) and "<REDACTED:credential#1>" in shown and HOSTNAME in shown
    assert not _leaks(spans.mask(spans.loads(spans.dumps({"output": value}))["output"]))


def test_synthetic_secret_is_absent_from_a_public_projection():
    # A member of a secret class holds the placeholder; inside a stored text, the value after its label is masked.
    key = "5a4f3e2d1c0b9a8f7e6d5c4b3a291807"
    document = {"routing_key": SYNTHETIC, "host": HOSTNAME,
                "notes": ['{"routing_key": "%s", "event_action": "trigger"}' % key,
                          ('{"service_key": "%s"}' % key,)]}
    for projected in (core_public.project(document, "<redacted-secret>"), admin_public.project(document)):
        assert not _leaks(repr(projected)) and not _leaks(repr(projected), key) and projected["host"] == HOSTNAME
    for shown in (core_public.public_value(document, "<redacted-secret>"), admin_public.public_value(document)):
        assert not _leaks(shown, key)
