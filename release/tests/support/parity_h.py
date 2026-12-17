"""Offline, targeted Helper checks against 1.0.23, built on parity_kua.py (inventory, container run, strictness).

Run from a checkout with the matching engine image, like parity_kua.py:
    ENGINE_IMAGE=... python3 -B release/tests/support/parity_h.py [replay] [reference]
Steps, in this order, each failing the run:
1. the 1.0.23 input inventory (parity_kua.inventory): 2 205 `.out` files, 295 replayable Helper cases;
   (after 2: the replay inventory, 295 recordings and 67 boundary cases with unique ids and the pinned normalization)
2. the test accounting: every Helper test definition of 1.0.23 (h-testy.tsv, SHA-256 pinned) is still present in the same
   file, or is one of the declared renames; additions are listed apart; the skip and xfail markers are the pinned 1.0.23 inventory (file, test, kind) plus the one recording mode;
3. `replay`: the 295 recorded queries and the 67 boundary cases (test_query_replay) and the planted secrets of every
   Helper path (test_parity_secrets);
4. `reference`: the Helper results recorded from the 1.0.23 engine (the k_parity references) and the catalogue, policy and
   table suites named in the plan.
A skipped, deselected or xfailed test is a failure (parity_kua.run).
"""
import ast
from collections import Counter
import csv
from pathlib import Path
import sys

import parity_kua

ROOT = parity_kua.ROOT
FIXTURES = parity_kua.FIXTURES
HELPER_TESTS = "components/netops-helper/tests"
OLD_TESTS_SHA256 = "2ae09585075e626b110fffed977772b772ff98035a50b1cee3705a3f24b9ba6c"
OLD_FILES, OLD_DEFINITIONS = 346, 5152  # pocty.tsv, row Helper (the CI reports of 1.0.23 are not available)
RECORDS_SHA256 = "ec88523b74a82915647af98cc791893a74450e65577a860a470eaf86372d0f63"
BOUNDARIES_SHA256 = "4d30f095730d16ebc4f36cb60be01d3682bf3eb4f8bc1ea16afd45b9441ce2ca"
OLD_MARKERS_SHA256 = "40977842c5b0d2c8a5d58931cbedfcf5fac603ac74293ea03ab7330d2bfe0505"
OLD_SKIP_MARKERS = 26  # h-znacky.tsv: the skip/xfail markers of 1.0.23 by file, enclosing test and kind
# Test definitions that exist in 1.0.23 under another name in the same file.
RENAMED = {
    ("test_error_branches_helper_config_read.py", "",
     "test_full_capture_with_an_unparseable_line_names_the_line"):
        "test_full_capture_with_an_unparseable_line_is_unverifiable_without_naming_the_line",
    ("test_sanitize.py", "", "test_parameterized_http_authorization_preserves_scope"):
        "test_parameterized_http_authorization_keeps_only_the_scheme",
    ("test_engine_safety.py", "", "test_legacy_ssh_profile_tables_share_one_vocabulary"):
        "test_legacy_ssh_profiles_have_one_source",
    ("test_derived_visibility.py", "", "test_fortios_wifi_triage_hides_the_last_failure_and_the_hypothesis_quoting_it"):
        "test_fortios_wifi_triage_never_quotes_the_last_failure",
    # CHANGELOG 1.0.24, config_snapshot_incomparable (section in dfde2183, firmware in 83a4fa45).
    ("test_config_diff_ios_family.py", "", "test_fortios_diff_keeps_its_keys_and_plain_refusal"):
        "test_fortios_diff_keeps_its_keys_and_reports_incomparable_snapshots",
    ("test_config_diff_fortios_line.py", "", "test_another_firmware_stays_a_plain_incomparable_refusal"):
        "test_another_firmware_is_incomparable_without_a_pagination_restart",
}
# The only new skip marker: a recording mode of the 1.0.24 parity test, taken only when NETOPS_PARITY_RECORD is set.
ALLOWED_NEW_SKIPS = Counter({("test_engine_config_parity.py", "test_the_replayed_reference_is_the_recorded_one", "skip"): 1})
SKIP_NAMES = ("skip", "skipif", "xfail", "importorskip")

SUITES = {
    "replay": ["test_query_replay", "test_parity_secrets"],
    "reference": [
        "test_tables_k_parity", "test_read_policy_k", "test_ft_read_tables", "test_transport_lanes_parity",
        "test_hproxy5_k", "test_proxy_contract_k", "test_configuration1_k", "test_configuration2_k",
        "test_configuration_role_parity", "test_engine_read_parity", "test_engine_events_parity",
        "test_engine_diagnostics_parity", "test_engine_lanes_parity", "test_engine_planned_parity",
        "test_engine_vdom_triage_parity", "test_engine_wifi_schema_parity", "test_engine_config_parity",
        "test_plugin_host_helper", "test_policy_parity", "test_tables_real_output", "test_proxy_contracts",
        "test_query_catalog_docs", "test_fortiextender_firmware",
    ],
}


def definitions(base):
    """Test functions and methods of every test_*.py below base: (path relative to the tests, class scope, name)."""
    found = []
    for path in sorted(base.rglob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))

        def walk(node, scope):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if child.name.startswith("test_"):
                        found.append((path.relative_to(base).as_posix(), ".".join(scope), child.name))
                elif isinstance(child, ast.ClassDef):
                    walk(child, [*scope, child.name])
        walk(tree, [])
    return found


def skip_markers(base):
    """Skip/xfail markers below base as a Counter of (file, enclosing test or class, kind)."""
    found = Counter()
    for path in sorted(base.rglob("*.py")):
        def walk(node, scope):
            for child in ast.iter_child_nodes(node):
                inner = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else scope
                kind = child.attr if isinstance(child, ast.Attribute) else child.id if isinstance(child, ast.Name) else None
                if kind in SKIP_NAMES:
                    found[path.relative_to(base).as_posix(), scope, kind] += 1
                walk(child, inner)
        walk(ast.parse(path.read_text(encoding="utf-8")), "")
    return found


def old_markers():
    table = parity_kua.checked(FIXTURES / "h-znacky.tsv", OLD_MARKERS_SHA256).decode()
    rows = csv.DictReader(table.splitlines(), delimiter="\t")
    return Counter({(row["file"], row["test"], row["kind"]): int(row["count"]) for row in rows})


def accounting():
    table = parity_kua.checked(FIXTURES / "h-testy.tsv", OLD_TESTS_SHA256).decode()
    old = [(Path(row["file"]).relative_to(HELPER_TESTS).as_posix(), row["scope"], row["name"])
           for row in csv.DictReader(table.splitlines(), delimiter="\t")]
    if len(old) != OLD_DEFINITIONS or len({item[0] for item in old}) != OLD_FILES:
        raise SystemExit("Helper test list differs from pocty.tsv")
    base = ROOT / HELPER_TESTS
    current = definitions(base)
    if len(set(current)) != len(current):
        raise SystemExit("Duplicate Helper test definitions")
    present, missing, renamed = set(current), [], []
    for item in old:
        if item in present:
            present.discard(item)
        elif item in RENAMED and (item[0], item[1], RENAMED[item]) in present:
            present.discard((item[0], item[1], RENAMED[item]))
            renamed.append(item)
        else:
            missing.append(item)
    if missing:
        raise SystemExit("Helper tests lost since 1.0.23: " + ", ".join(f"{p}::{n}" for p, _, n in missing[:10]))
    old_files = {item[0] for item in old}
    new_files = Counter(item[0] for item in present if item[0] not in old_files)
    extended = Counter(item[0] for item in present if item[0] in old_files)
    print(f"helper tests 1.0.23: {len(old)} definitions in {OLD_FILES} files; now {len(current)} in "
          f"{len({item[0] for item in current})} files", flush=True)
    print(f"  unchanged in the same file {len(old) - len(renamed)}, renamed in the same file {len(renamed)}, "
          "moved to Core/plugin 0, lost 0", flush=True)
    print(f"  additions {len(present)}: {sum(new_files.values())} in {len(new_files)} new files, "
          f"{sum(extended.values())} in {len(extended)} existing files", flush=True)
    expected = old_markers()
    if sum(expected.values()) != OLD_SKIP_MARKERS:
        raise SystemExit("Helper marker list differs from the 1.0.23 count")
    markers = skip_markers(base)
    if markers != expected + ALLOWED_NEW_SKIPS:
        raise SystemExit("Helper skip/xfail markers changed: removed " + ", ".join(map(str, (expected - markers))) +
                         "; added " + ", ".join(map(str, (markers - expected - ALLOWED_NEW_SKIPS))))
    print(f"  skip/xfail markers {sum(markers.values())} (1.0.23: {OLD_SKIP_MARKERS}, identical by file, test and kind; "
          "new: only the recording mode of test_engine_config_parity)", flush=True)


def replay_inventory():
    """The recorded queries and boundary cases are the pinned 295 and 67 with unique ids. The same totals are asserted
    in test_query_replay.py:22-29 (test_reference_inventory), the normalization of captured_at and operation_id in
    support/query_replay.py:22-29 (load); both run in the replay suite."""
    records = parity_kua.json.loads(parity_kua.checked(FIXTURES / "zaznamy/zaznamy.json", RECORDS_SHA256))
    boundaries = parity_kua.json.loads(parity_kua.checked(FIXTURES / "zaznamy/hranice.json", BOUNDARIES_SHA256))
    if records["meta"]["normalizovana_pole"] != ["captured_at", "operation_id"] or boundaries["meta"][
            "normalizovana_pole"] != ["captured_at", "operation_id"]:
        raise SystemExit("Replay normalization differs from captured_at and operation_id")
    ids = [case["id"] for case in records["zaznamy"]]
    boundary_ids = [case["id"] for case in boundaries["pripady"]]
    if len(ids) != 295 or len(set(ids)) != 295 or len(boundary_ids) != 67 or len(set(boundary_ids)) != 67:
        raise SystemExit("Replay: expected 295 recordings and 67 boundary cases with unique ids")
    bases = {case["input"]["path"] for case in records["zaznamy"]}
    if {case["input"]["base_path"] for case in boundaries["pripady"]} - bases:
        raise SystemExit("Replay: a boundary case has no recorded base")
    print(f"replay inventory: {len(ids)} recordings, {len(boundary_ids)} boundary cases, ids unique, "
          "every boundary case based on a recording", flush=True)


if __name__ == "__main__":
    parity_kua.inventory()
    accounting()
    replay_inventory()
    names = sys.argv[1:] or list(SUITES)
    for name in names:
        parity_kua.SUITES["helper"] = SUITES[name]
        print(f"=== helper {name} ===", flush=True)
        parity_kua.run("helper")
