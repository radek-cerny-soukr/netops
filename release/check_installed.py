"""Check the product underneath the unit tests on each image architecture."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import sysconfig

ROOT = Path(__file__).resolve().parents[1]
ROLES = ("core", "helper", "auditor", "admin")
SOURCES = {role: ROOT / "components" / ("netops-" + role) / "src" for role in ROLES}


def snapshot(source, role):
    if source:
        sys.path[:0] = [str(ROOT / "src"), str(SOURCES["core"])]
        if role != "core":
            sys.path.insert(0, str(SOURCES[role]))
    if role == "core":
        from netops_core import platforms, tested

        return dict(
            inventory=list(platforms.MANIFEST),
            firmware=tested.VERIFIED_FIRMWARE,
            helper_inventory=platforms.HELPER_INVENTORY,
            helper_catalogs=dict(platforms.HELPER_CATALOGS),
            admin_profiles=dict(platforms.ADMIN_PROFILES),
            auditor_catalogs=dict(platforms.AUDITOR_CATALOGS),
        )
    if role == "helper":
        from netops_helper import plugin_host
    elif role == "auditor":
        from netops_auditor import plugin_host
    elif role == "admin":
        from netops_admin import plugin_host
    else:
        raise ValueError(role)

    registry = plugin_host.registry()
    result = {
        "role": registry.role.value,
        "plugins": [plugin.id for plugin in registry.plugins],
        "systems": list(registry.systems),
        "aliases": list(registry.aliases.items()),
        "operations": [(op.os, op.name, cap.variant.name, cap.slots)
                       for op, capabilities in registry.operations.items() for cap in capabilities],
    }
    if role == "helper":
        result.update(helper_snapshot())
    elif role == "auditor":
        catalogs, _ = plugin_host.cisco_audit().catalog_checks()
        result["catalogs"] = [(name, catalog.path.name, hashlib.sha256(catalog.path.read_bytes()).hexdigest())
                              for name, catalog in catalogs.items()]
    else:
        from netops_core import __file__ as core_file

        profiles = Path(core_file).parent / "plugins/cs/plan/profiles"
        result["profiles"] = [(name, hashlib.sha256(path.read_bytes()).hexdigest())
                              for name, _, _, path in plugin_host.profile_files() if path.parent == profiles]
    return result


def helper_snapshot():
    from netops_helper import proxy
    from netops_helper.query_catalog import READ_QUERIES
    from netops_helper.read_policy import public_query_catalog, public_query_metadata

    return dict(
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


def probe(mode, role):
    flags = ["-I", "-B"]
    if mode == "source":
        flags.append("-S")  # No fallback to installed packages in the source probe.
    return subprocess.check_output([sys.executable, *flags, __file__, mode, role])


def main():
    from engine_regression import installed_file_mismatches

    installed = Path(sysconfig.get_path("purelib"))
    for source in (ROOT / "src", *SOURCES.values()):
        errors = installed_file_mismatches(source, installed, ROOT)
        if errors:
            raise SystemExit("Installed files differ: " + ", ".join(errors))

    check_snapshots()


def check_snapshots():
    # Compare serialized bytes. Dictionary equality would discard public order.
    with ThreadPoolExecutor(max_workers=2) as pool:
        for role in ROLES:
            expected, image = pool.map(probe, ("source", "installed"), (role, role))
            if expected != image:
                raise SystemExit(f"Installed registries, catalog order or slots differ from source ({role})")
            if role == "helper":
                data = json.loads(image)
    print("Installed files, registries, order and slots match:",
          sum(map(len, data["queries"].values())), "queries,",
          sum(map(len, data["proxy"].values())), "proxy queries")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        main()
    else:
        print(json.dumps(snapshot(sys.argv[1] == "source", sys.argv[2])))
