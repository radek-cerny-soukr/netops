"""Check the product underneath the unit tests on each image architecture."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import sysconfig

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [ROOT / "src", *(ROOT / "components" / ("netops-" + role) / "src"
                          for role in ("core", "helper", "auditor", "admin"))]


def snapshot(source):
    # Each snapshot starts in its own isolated interpreter, without the caller's
    # search path or previously loaded packages.
    if source:
        sys.path[:0] = map(str, SOURCES)
    from netops_admin import plugin_host as admin
    from netops_auditor import plugin_host as auditor
    from netops_core import platforms, tested
    from netops_helper import plugin_host as helper, proxy
    from netops_helper.query_catalog import READ_QUERIES
    from netops_helper.read_policy import public_query_catalog, public_query_metadata

    result = {}
    for host in (helper, auditor, admin):
        registry = host.registry()
        result[registry.role.value] = {
            "plugins": [plugin.id for plugin in registry.plugins],
            "systems": list(registry.systems),
            "aliases": list(registry.aliases.items()),
            "operations": [(op.os, op.name, cap.variant.name, cap.slots)
                           for op, capabilities in registry.operations.items() for cap in capabilities],
        }
    result.update(
        inventory=list(platforms.MANIFEST),
        firmware=tested.VERIFIED_FIRMWARE,
        helper_inventory=platforms.HELPER_INVENTORY,
        helper_catalogs=dict(platforms.HELPER_CATALOGS),
        admin_profiles=dict(platforms.ADMIN_PROFILES),
        auditor_catalogs=dict(platforms.AUDITOR_CATALOGS),
        queries={profile: {name: [(key, slot.inventory, slot.kind, slot.lookup_only,
                                   key in query.optional_slots, key in query.filter_slots)
                                  for key, slot in query.slots.items()]
                           for name, query in queries.items()}
                 for profile, queries in READ_QUERIES.items()},
        public=public_query_catalog(),
        metadata=public_query_metadata(),
        # Only the name sets have no public order.
        proxy={profile: sorted(names) for profile, names in proxy.READ_QUERY_NAMES.items()},
        proxy_slots=proxy.READ_QUERY_SLOTS,
    )
    return result


def probe(mode):
    flags = ["-I", "-B"]
    if mode == "source":
        flags.append("-S")  # No fallback to installed packages in the source probe.
    return subprocess.check_output([sys.executable, *flags, __file__, mode])


def main():
    from engine_regression import installed_file_mismatches

    installed = Path(sysconfig.get_path("purelib"))
    for source in SOURCES:
        errors = installed_file_mismatches(source, installed, ROOT)
        if errors:
            raise SystemExit("Installed files differ: " + ", ".join(errors))

    check_snapshots()


def check_snapshots():
    # Compare serialized bytes. Dictionary equality would discard public order.
    with ThreadPoolExecutor(max_workers=2) as pool:
        expected, image = pool.map(probe, ("source", "installed"))
    if expected != image:
        raise SystemExit("Installed registries, catalog order or slots differ from source")
    data = json.loads(image)
    print("Installed files, registries, order and slots match:",
          sum(map(len, data["queries"].values())), "queries,",
          sum(map(len, data["proxy"].values())), "proxy queries")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        main()
    else:
        print(json.dumps(snapshot(sys.argv[1] == "source")))
