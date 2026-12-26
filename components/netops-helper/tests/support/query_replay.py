"""Replay the frozen 1.0.23 Helper observations, without reclassifying any inputs."""
import importlib.util
import inspect
import json
from pathlib import Path

from netops_core.disclosure_strict import strict_layer
from netops_core.platforms import HELPER_CATALOGS
from netops_helper import read_policy, read_visibility, tables
from netops_helper.query_catalog import READ_QUERIES
from support.k_parity import as_recorded

ROOT = Path(__file__).resolve().parents[4]
# Use the recorder's transport, normalization and projections without changing sys.path.
_spec = importlib.util.spec_from_file_location("parity_record", ROOT / "release/tests/support/parity_record.py")
record = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(record)
FIXTURES = ROOT / record.FIXTURES / "zaznamy"


def _profile(binding):
    """The current profile of a recorded binding: the recordings keep their 1.0.23 platform names (extreme_exos), the
    reader normalizes them through the one platform table (xt-id)."""
    return HELPER_CATALOGS.get(binding["platform"], binding["platform"])


class InterfaceError(ValueError):
    """The recording can no longer be submitted to the current Helper as recorded."""


def load(filename, key):
    document = json.loads((FIXTURES / filename).read_bytes())
    meta = document["meta"]
    if (meta["verze_zaznamu"] != 1 or record.VERZE_ZAZNAMU != 1
            or meta["normalizovana_pole"] != ["captured_at", "operation_id"]
            or tuple(meta["normalizovana_pole"]) != record.NORMALIZOVANA_POLE):
        raise InterfaceError(f"{filename}: incompatible recording format or normalization")
    return document[key]


def check_interface(binding):
    # The recorder captures exceptions as observations. Detect incompatible calls before that happens.
    for module, name, positional, keywords in (
        (read_policy, "render_read_query", "platform query_name parameters inventory", {}),
        (read_visibility, "ssh_read", "auth target platform query parameters offset max_bytes content_sha256", {}),
        (tables, "parse", "profile table query text", {"rc": 0, "command": ""}),
    ):
        names = positional.split()
        try:
            signature = inspect.signature(getattr(module, name))
            signature.bind(*([None] * len(names)), **keywords)
            if list(signature.parameters)[:len(names)] != names:
                raise TypeError
        except (AttributeError, TypeError, ValueError):
            raise InterfaceError(f"Changed Helper interface: {module.__name__}.{name}") from None

    profile, query = _profile(binding), binding["query"]
    if query not in READ_QUERIES.get(profile, {}):
        raise InterfaceError(f"{profile}/{query}: missing catalog query")
    if record.tabulky_dotazu(profile, query) != binding["tables"]:
        raise InterfaceError(f"{profile}/{query}: changed parser bindings")
    command, refusal = record.vykresli(profile, query, binding["parameters"])
    if refusal is not None or command != binding["command"]:
        raise InterfaceError(f"{profile}/{query}: changed parameters or rendered command")


def _capture(source):
    data = (ROOT / source["path"]).read_bytes()
    if record.sha_bytes(data) != source["sha256"] or len(data) != source["bytes"]:
        raise ValueError(f"{source['path']}: capture differs from 1.0.23")
    return data.decode("utf-8", "replace")


def _policy_without_inventory(case):
    binding = case["binding"]
    refusal = None
    try:
        read_policy.render_read_query(binding["platform"], binding["query"], dict(binding["parameters"]), {})
    except ValueError as exc:
        refusal = str(exc)
    policy = {"allowed": refusal is None, "command": None, "refusal": refusal}
    # This variant alone hashes the entire case, including the input and binding.
    result = {key: case[key] for key in ("id", "input", "binding")}
    result["policy"] = policy
    return {"policy": policy, "output_sha256": record.sha_obj(result)}


def _observe(case, captures):
    binding, source = case["binding"], case["input"]
    check_interface(binding)
    variant = source.get("transformation")
    base = captures[source["base_path"]] if variant else case
    text = _capture(base["input"])
    if variant:
        if source["base_sha256"] != base["input"]["sha256"]:
            raise ValueError(f"{case['id']}: wrong base capture")
        if variant == "zamitnuty_pozadavek":
            return _policy_without_inventory(case)
        if variant == "zamitnuty_zarizenim":
            text, rc = record.ODMITNUTI_ZARIZENI[_profile(binding)]
            if rc != binding["rc"]:
                raise ValueError(f"{case['id']}: changed refusal rc")
        else:
            text = dict(record.mutace(text))[variant]
        if record.sha_bytes(text.encode()) != source["sha256"] or len(text.encode()) != source["bytes"]:
            raise ValueError(f"{case['id']}: changed boundary input")

    # A missing identity stays missing. The recorder still checks the policy, status,
    # refusal, masking and parsers, and records why ssh_read is unavailable.
    path = base["binding"]["identity_path"]
    identity = _capture(captures[path]["input"]) if path else None
    return record.zpracuj(_profile(binding), binding["query"], dict(binding["parameters"]),
                          binding["command"], binding["rc"], binding["tables"], text, identity)


# The two recorded cases whose strict page now keeps normalized.profile: the device output contains the
# short profile name (exos) but not the 1.0.23 spelling (extreme_exos). The release declares this ssh_read state
# change in its reviewed declaration of API changes. Every other difference stays visible.
STRICT_PROFILE_ON_PAGE = frozenset({
    "components/netops-helper/tests/fixtures/real/switch_services_exos_20261117/x435/version.out",
    "components/netops-helper/tests/fixtures/real/switch_services_exos_20261117/x440/version.out",
})


# The strict layer id of 1.0.23. NetOps 1.0.28 added the Fabric Engine command "ip-source-address" to the strict tables,
# which changes the id that every platform reports. The projected content is compared as it is.
RECORDED_LAYER = "strict-allowlist-1:743076527869"


def replay(case, captures):
    recorded, current = case["binding"]["platform"], _profile(case["binding"])

    # Restore the spelling and the layer id in the private recorder, before computing every digest.
    normalize = record.normalizuj

    def recorded_value(value):
        # The recorder calls this for every nested value, so one level is enough here.
        item = as_recorded(normalize(value), current, recorded)
        if isinstance(item, dict) and item.get("strict_layer") == strict_layer():
            item["strict_layer"] = RECORDED_LAYER
        # In strict mode only values found on the delivered page survive _normalized_page.
        # A page may contain the short profile name but not its original spelling.
        if (case["id"] in STRICT_PROFILE_ON_PAGE and isinstance(item, dict)
                and "strict_coverage" in item and "untrusted_device_output" in item):
            parsed = item.get("normalized")
            if (isinstance(parsed, dict) and parsed.get("profile") == recorded
                    and recorded not in item["untrusted_device_output"]):
                del parsed["profile"]
        return item

    try:
        record.normalizuj = recorded_value
        actual = _observe(case, captures)
    finally:
        record.normalizuj = normalize
    expected = {k: v for k, v in case.items() if k not in ("id", "input", "binding")}
    # Compare every field, including reasons and coverage, even if a stored digest is stale.
    # Never include device text, parameter values or exception messages in the failure report.
    changed = [key for key in sorted(expected.keys() | actual.keys())
               if key not in actual or key not in expected or record.kanon(expected[key]) != record.kanon(actual[key])]
    if changed:
        raise AssertionError(f"{case['id']}: differs from 1.0.23 in {', '.join(changed)}")
