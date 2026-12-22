"""Every local list of tested firmware names measured identities, or says why it does not.

The roles, Core and the Fortinet plugin keep local lists of the builds an operation or a read was tested on (navrh-v4, inventory of local
declarations: 79 places originally in 47 files; JOINED below names the two that only join other lists, so 48 files hold 76 local
assignments, including six consumers of the Extreme declaration). A list may be a condition of the role. The test only compares, and it compares
identities, not tokens: a version with its build (the build as a string, "0253" is not "253"), in the context of the
tuple, dict or string that spells it out, and of the model where the list names one. A model is a platform of the
catalogue by its name or by a documented spelling (ALIASES); a model that is neither is a problem. Each identity must
be measured in the Core table (netops_core/tested.py) or in a build of the platform catalogue of
release/support-records.json, on the platforms of its model where the list names one, unless an exception below
names it and the reason. A list with a documented scope (SCOPES) is compared as (platform, identity) pairs with the
builds of exactly those platforms: an item with a model stands for the platforms of that model, an item without one
for every platform of the scope; for "exact" the list must also name every pair. A list that names no identity needs
a stated reason (NO_IDENTITIES). The decision stays with the roles. No list declares a narrower scope of one
operation in its source in a form this test could compare (live_admin_builds.py names the evidence records of its
entries only in comments), so the narrowest scope compared is the platform.
The sources are read as text; no product module is imported.
"""
import ast
import copy
import json
from pathlib import Path
import re
import tempfile
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
from release.support_records import fortinet_audit_resources  # noqa: E402

COMPONENTS = ROOT / "components"
AUDIT = fortinet_audit_resources().relative_to(COMPONENTS).as_posix()
FT = "netops-core/src/netops_core/plugins/ft"
XT = "netops-core/src/netops_core/plugins/xt"
TESTED = COMPONENTS / "netops-core/src/netops_core/tested.py"
RECORDS = ROOT / "release/support-records.json"

# These six local assignments now read the plugin declaration. Keep checking
# that they exist and that none becomes a second source of measurements.
XT_CONSUMERS = {
    "netops-admin/src/netops_admin/live_admin_builds.py": ("X4XX",),
    f"{XT}/audit/l1_fabric_engine.py": ("DEFAULT_BUILDS",),
    f"{XT}/plan/fabric_engine_enrollment.py": ("_GUARD_BUILDS",),
    f"{XT}/disclosure/config_exos_adapter.py": ("TESTED", "TESTED_VM", "TESTED_SWITCH_ENGINE"),
}
XT_BUILDS = f"{XT}/identity/tested_builds.py"

INVENTORY = {
    XT_BUILDS: ("SE_VM", "SE_X440", "SE_UNIVERSAL", "FE_VM", "FE_VERIFIED", "CONNECTION"),
    XT + "/adapter/backup_exos.py": ('TESTED_BUILDS',),
    "netops-admin/src/netops_admin/backup_junos.py": ('TESTED',),
    "netops-admin/src/netops_admin/backup_nxos.py": ('TESTED',),
    "netops-admin/src/netops_admin/backup_xe.py": ('TESTED',),
    "netops-admin/src/netops_admin/eos_clear.py": ('FIRMWARE',),
    "netops-admin/src/netops_admin/eos_maintenance.py": ('TESTED_VERSIONS',),
    f"{XT}/plan/exos.py": ('PORT_ACTION_FIRMWARE', 'CLEAR_FIRMWARE', 'L3_FIRMWARE'),
    XT + "/adapter/exos_maintenance.py": ('VERSIONS',),
    XT + "/adapter/exos_save.py": ('VERSIONS',),
    "netops-core/src/netops_core/plugins/xt/plan/exos_services.py": ('VERSIONS',),
    f"{FT}/plan/fortiadc.py": ('CLEAR_FIRMWARE',),
    f"{FT}/plan/fortiadc_counter_actions.py": ('ARP_DELETE_FIRMWARE',),
    f"{FT}/plan/fortios.py": ('SESSION_FIRMWARE', 'G21_FIRMWARE', 'IPSEC_FIRMWARE', 'SERVICE_SHAPES_FIRMWARE'),
    f"{FT}/plan/fortios_lease.py": ('FIRMWARE',),
    f"{FT}/adapter/fortios_restore.py": ('MEASURED',),
    f"{FT}/plan/fortios_scoped_actions.py": ('FIRMWARE',),
    f"{FT}/plan/fortios_write_scope.py": ('EXACT_VERSIONS',),
    "netops-admin/src/netops_admin/ios.py": ('WIRELESS_FIRMWARE', 'CLEAR_FIRMWARE'),
    "netops-admin/src/netops_admin/junos_clear.py": ('FIRMWARE',),
    "netops-admin/src/netops_admin/live_admin_builds.py": ('BUILDS',),
    f"{FT}/identity/tested_builds.py": ('CONNECTION', '_FORTIADC_LIVE', '_IPSEC_LIVE', 'FUNCTIONS'),
    "netops-admin/src/netops_admin/nxos_clear.py": ('FIRMWARE',),
    f"{AUDIT}/checks_fortiadc.py": ('TESTED', 'FULL_READ_VERIFIED'),
    "netops-auditor/src/netops_auditor/disclosure.py": ('FORTI_FIRMWARE',),
    f"{AUDIT}/fortiswitch_audit.py": ('TESTED_SWITCH_FIRMWARE',),
    "netops-auditor/src/netops_auditor/ruckus_zoneflex_collect.py": ('TESTED_BUILDS',),
    "netops-helper/src/netops_helper/config_arista_eos_adapter.py": ('TESTED',),
    "netops-helper/src/netops_helper/config_cisco_ios_adapter.py": ('TESTED',),
    "netops-helper/src/netops_helper/config_cisco_nxos_adapter.py": ('TESTED',),
    "netops-helper/src/netops_helper/config_cisco_xe_adapter.py": ('TESTED',),
    f"{XT}/disclosure/config_exos_adapter.py": ('BACKUP_IDENTITIES',),
    f"{FT}/disclosure/config_fortiadc.py": ('SUPPORTED', 'TESTED'),
    f"{FT}/disclosure/config_fortios.py": ('_BUILDS',),
    "netops-helper/src/netops_helper/config_junos_adapter.py": ('TESTED',),
    "netops-helper/src/netops_helper/engine.py": ('TESTED_RUCKUS',),
    f"{FT}/read/fortios_diagnostics.py": ('IDENTITIES', 'TUPLE_IDENTITIES', 'RANGE_TUPLE_IDENTITIES', 'PREFIX_RANGE_IDENTITIES', 'TIMESTAMP_IDENTITIES', 'G09_IDENTITIES', 'RECIPE_IDENTITIES', 'IPV6_TARGET_IDENTITIES', 'NAME_TARGET_IDENTITIES', 'SOURCE_IDENTITIES', 'G10_IDENTITIES'),
    f"{FT}/read/fortios_monitoring.py": ('_UNAVAILABLE_FORMS',),
    "netops-helper/src/netops_helper/overview/cisco.py": ('IOS_TESTED', 'XE_TESTED', 'NXOS_TESTED'),
    f"{FT}/read/overview/fortinet.py": ('TESTED',),
    "netops-helper/src/netops_helper/query_catalog/junos.py": ('TESTED_JUNOS_PLATFORM',),
    f"{FT}/read/_vpn_health.py": ('IDENTITIES',),
    "netops-helper/src/netops_helper/triage_health.py": ('XE_HEALTH_QUERIES', 'C9800_HA_QUERIES', 'EXOS_HEALTH_TESTED'),
    "netops-helper/src/netops_helper/triage_routing.py": ('CISCO_RUNBOOK_TESTED',),
    f"{FT}/read/triage_vpn.py": ('DETAIL_IDENTITIES',),
    "netops-helper/src/netops_helper/triage_wifi.py": ('RUCKUS_IDENTITIES',),
    "netops-core/src/netops_core/c9800.py": ('DOCUMENTED_RELEASES',),
}

# Lists that name no version or build of their own, with the reason. An empty declaration is not among them.
NO_IDENTITIES = {
    (f"{FT}/plan/fortios_write_scope.py", "EXACT_VERSIONS"): "empty on purpose: no profile write in a VDOM is qualified yet (the module says so)",
    ("netops-auditor/src/netops_auditor/disclosure.py", "FORTI_FIRMWARE"): "derived from the FORTI_TABLES of the module, no literal build",
    (f"{XT}/disclosure/config_exos_adapter.py", "READ_IDENTITIES"): "joins TESTED, TESTED_VM and TESTED_SWITCH_ENGINE of the module",
    (f"{XT}/disclosure/config_exos_adapter.py", "BACKUP_IDENTITIES"): "joins TESTED and TESTED_VM of the module",
    (f"{FT}/disclosure/config_fortiadc.py", "TESTED"): "joins SUPPORTED of the module",
    (f"{FT}/identity/tested_builds.py", "FUNCTIONS"): "joins _FORTIADC_LIVE and _IPSEC_LIVE of the module",
    ("netops-helper/src/netops_helper/engine.py", "TESTED_RUCKUS"): "release and build come from the constants of wifi_parse",
    ("netops-helper/src/netops_helper/triage_wifi.py", "RUCKUS_IDENTITIES"): "release and build come from the constants of wifi_parse",
    (f"{FT}/read/fortios_diagnostics.py", "RECIPE_IDENTITIES"): "per recipe the G09_IDENTITIES of the module",
    (f"{FT}/read/fortios_diagnostics.py", "IPV6_TARGET_IDENTITIES"): "alias of G09_IDENTITIES",
    (f"{FT}/read/fortios_diagnostics.py", "NAME_TARGET_IDENTITIES"): "alias of G09_IDENTITIES",
    (f"{FT}/read/fortios_diagnostics.py", "SOURCE_IDENTITIES"): "alias of G09_IDENTITIES",
    ("netops-helper/src/netops_helper/overview/cisco.py", "IOS_TESTED"): "alias of IOS_HEALTH_TESTED of triage_health",
    ("netops-helper/src/netops_helper/overview/cisco.py", "XE_TESTED"): "alias of XE_HEALTH_TESTED of triage_health",
    ("netops-helper/src/netops_helper/triage_health.py", "XE_HEALTH_QUERIES"): "names of queries, not of builds",
    ("netops-helper/src/netops_helper/triage_health.py", "C9800_HA_QUERIES"): "names of queries, not of builds",
}

VM64 = ("FortiGate-VM64 8.0.2 build0251 is measured live in NetOps 1.0.5 (docs/verified-support.md, live measurements of 1.0.5); "
        "the catalogue measures FortiGate-VM on 8.0.3 build0253 only")

# (file, name) -> the identities that no measured build of this tree names, with the reason. Each one keeps the behaviour of 1.0.22.
# An identity is a string (any model of the list) or a (model, identity) pair (only on that model).
EXCEPTIONS = {
    ("netops-core/src/netops_core/c9800.py", "DOCUMENTED_RELEASES"): (
        ("17.03.05b", "17.9.2"), "documented releases of the controller, shown with their origin and no live claim"),
    ("netops-admin/src/netops_admin/ios.py", "WIRELESS_FIRMWARE"): (
        ("17.3.5b",), "docs/admin-configuration.md: this operation is covered by automated tests only"),
    (f"{FT}/read/fortios_diagnostics.py", "IDENTITIES"): (
        (("FortiGate-VM64-KVM", "7.6.7 build3704"), ("FortiGate-VM64-KVM", "8.0.0 build0167"), ("FortiGate-VM64", "8.0.2 build0251")),
        "the identities FortiGate-VM64-KVM 7.6.7 build3704 and 8.0.0 build0167 are no platform build of the catalogue; FortiOS 8.0.0 build0167 is described in docs/verified-support.md, the other one has no record. " + VM64),
    (f"{FT}/read/fortios_diagnostics.py", "TUPLE_IDENTITIES"): ((("FortiGate-VM64", "8.0.2 build0251"),), VM64),
    (f"{FT}/read/fortios_diagnostics.py", "TIMESTAMP_IDENTITIES"): ((("FortiGate-VM64", "8.0.2 build0251"),), VM64),
}

# (file, name) -> (kind, platforms of release/support-records.json): the documented scope of the list.
# "exact": the list names every measured build of these platforms and nothing else, so a removed item is found.
# "within": the list is a narrower scope of them (a sub-range the role documents); each identity is measured there.
SCOPES = {
    ("netops-admin/src/netops_admin/backup_junos.py", "TESTED"): ("exact", ('vjunos-switch',)),
    ("netops-admin/src/netops_admin/junos_clear.py", "FIRMWARE"): ("exact", ('vjunos-switch',)),
    ("netops-helper/src/netops_helper/config_junos_adapter.py", "TESTED"): ("exact", ('vjunos-switch',)),
    ("netops-helper/src/netops_helper/query_catalog/junos.py", "TESTED_JUNOS_PLATFORM"): ("exact", ('vjunos-switch',)),
    ("netops-admin/src/netops_admin/backup_nxos.py", "TESTED"): ("exact", ('nexus-9000v',)),
    ("netops-admin/src/netops_admin/nxos_clear.py", "FIRMWARE"): ("exact", ('nexus-9000v',)),
    ("netops-helper/src/netops_helper/config_cisco_nxos_adapter.py", "TESTED"): ("exact", ('nexus-9000v',)),
    ("netops-helper/src/netops_helper/overview/cisco.py", "NXOS_TESTED"): ("exact", ('nexus-9000v',)),
    ("netops-admin/src/netops_admin/backup_xe.py", "TESTED"): ("exact", ('iol-xe', 'iol-l2-xe')),
    ("netops-helper/src/netops_helper/config_cisco_xe_adapter.py", "TESTED"): ("exact", ('iol-xe', 'iol-l2-xe')),
    (f"{FT}/plan/fortiadc.py", "CLEAR_FIRMWARE"): ("exact", ('fortiadc-kvm',)),
    (f"{FT}/identity/tested_builds.py", "CONNECTION"): (
        "exact", ('fortigate-60f', 'fortigate-80f', 'fortigate-vm', 'fortiadc-kvm')),
    (f"{FT}/identity/tested_builds.py", "_FORTIADC_LIVE"): ("exact", ('fortiadc-kvm',)),
    (f"{FT}/identity/tested_builds.py", "_IPSEC_LIVE"): ("within", ('fortigate-60f', 'fortigate-vm')),
    (f"{FT}/plan/fortiadc_counter_actions.py", "ARP_DELETE_FIRMWARE"): ("exact", ('fortiadc-kvm',)),
    (f"{AUDIT}/checks_fortiadc.py", "TESTED"): ("exact", ('fortiadc-kvm',)),
    (f"{AUDIT}/checks_fortiadc.py", "FULL_READ_VERIFIED"): ("within", ('fortiadc-kvm',)),
    (f"{FT}/disclosure/config_fortiadc.py", "SUPPORTED"): ("exact", ('fortiadc-kvm',)),
    # Each scope covers the literals at their definition. FE_VERIFIED includes
    # FE_VM by reference. CONNECTION adds the unpatched release to SE_X440.
    (XT_BUILDS, "FE_VM"): ("exact", ("fabric_engine.vm",)),
    (XT_BUILDS, "FE_VERIFIED"): ("exact", ("fabric_engine.5320", "fabric_engine.4220")),
    (XT_BUILDS, "SE_X440"): ("within", ("x435", "x440-g2")),
    (XT_BUILDS, "CONNECTION"): ("within", ("x435", "x440-g2")),
    ("netops-auditor/src/netops_auditor/ruckus_zoneflex_collect.py", "TESTED_BUILDS"): ("exact", ('ruckus-zoneflex',)),
    (XT_BUILDS, "SE_VM"): ("exact", ('exos-vm',)),
    (XT_BUILDS, "SE_UNIVERSAL"): ("exact", ('exos.5320', 'exos.4220')),
    (f"{FT}/plan/fortios.py", "SESSION_FIRMWARE"): ("within", ('fortigate-60f',)),
    (f"{FT}/adapter/fortios_restore.py", "MEASURED"): ("within", ('fortigate-60f',)),
    (f"{FT}/read/fortios_diagnostics.py", "RANGE_TUPLE_IDENTITIES"): ("within", ('fortigate-60f',)),
    (f"{FT}/read/fortios_diagnostics.py", "G09_IDENTITIES"): ("within", ('fortigate-60f',)),
    (f"{FT}/read/fortios_diagnostics.py", "G10_IDENTITIES"): ("within", ('fortigate-60f',)),
    (f"{FT}/read/fortios_diagnostics.py", "PREFIX_RANGE_IDENTITIES"): ("within", ('fortigate-60f', 'fortigate-80f')),
    (f"{FT}/read/overview/fortinet.py", "TESTED"): ("within", ('fortigate-80f',)),
    (f"{FT}/read/triage_vpn.py", "DETAIL_IDENTITIES"): ("within", ('fortigate-60f',)),
    (f"{FT}/read/_vpn_health.py", "IDENTITIES"): ("within", ('fortigate-60f', 'fortigate-80f')),
    (f"{FT}/disclosure/config_fortios.py", "_BUILDS"): ("within", ('fortigate-60f', 'fortigate-80f')),
    (f"{FT}/read/fortios_monitoring.py", "_UNAVAILABLE_FORMS"): ("within", ('fortigate-80f',)),
    (f"{AUDIT}/fortiswitch_audit.py", "TESTED_SWITCH_FIRMWARE"): ("within", ('fortiswitch-108e', 'fortiswitch-224e-poe')),
    (XT + "/adapter/backup_exos.py", "TESTED_BUILDS"): ("within", ('exos-vm', 'x440-g2')),
    (XT + "/adapter/exos_maintenance.py", "VERSIONS"): ("within", ('x435', 'x440-g2')),
}

# READ_IDENTITIES joins three consumers of the Extreme declaration.
# EXOS_LOG_TESTED adds two measured builds to the health list.
JOINED = {
    (f"{XT}/disclosure/config_exos_adapter.py", "READ_IDENTITIES"): ("TESTED", "TESTED_VM", "TESTED_SWITCH_ENGINE"),
    ("netops-helper/src/netops_helper/triage_health.py", "EXOS_LOG_TESTED"): ("EXOS_HEALTH_TESTED",),
}

# Spellings of a model in the local lists that are no prefix of a platform name of the catalogue: the platforms they
# stand for and where that is documented. A model a list names that is neither is a problem.
ALIASES = {
    "ex9214": (("vjunos-switch",), "docs/verified-support.md: vJunos-switch ELS (reported model ex9214)"),
    "Nexus9000 C9300v": (("nexus-9000v",), "config_cisco_nxos_adapter.py: the Nexus 9000v (N9K-C9300v) prints cisco Nexus9000 C9300v Chassis"),
    "Linux": (("iol-xe", "iol-l2-xe"), "config_cisco_xe_adapter.py version_identity: the model field of the IOS XE header on IOL and IOL-L2 (Linux Software)"),
    "X86_64BI_LINUX-ADVENTERPRISEK9-M": (("iol-xe",), "docs/admin-configuration.md: the image of IOL XE (router)"),
    "X86_64BI_LINUX_L2-ADVENTERPRISEK9-M": (("iol-l2-xe",), "docs/admin-configuration.md: the image of IOL-L2 XE (switch)"),
    "FortiGate-VM64": (("fortigate-vm",), "docs/verified-support.md and docs/release-history.md: the hardware of FortiGate-VM"),
    "FortiGate-VM64-KVM": (("fortigate-vm",), "docs/verified-support.md: the KVM image of FortiGate-VM, a model scope of its own"),
    "5520-24T": (("fabric_engine.vm",), "docs/admin-configuration.md: the virtual Fabric Engine 9.3.1.0 (5520-24T, build FEGNS3.9.3.1.0.GA)"),
    "5320-48T-8XE-SwitchEngine": (("exos.5320",), "plugins/xt/identity/tested_builds.py SE_UNIVERSAL: the System Type of show switch"),
    "4220-12P-4X-SwitchEngine": (("exos.4220",), "plugins/xt/identity/tested_builds.py SE_UNIVERSAL: the System Type of show switch"),
    "7055": (("ruckus-zoneflex",), "netops_core/tested.py RUCKUS_ZONEFLEX_CORE_BUILDS: the model of the Ruckus ZoneFlex 7055"),
}

VERSION = re.compile(r"[A-Z]*\d+\.\d+[\w.\-]*(?:\([^)]*\))?[\w.\-]*")
FORM = re.compile(r"(\d+\.\d+\S*?)\s+build\s*(\d+)")
IMAGE = re.compile(r"(\S+) \(([A-Za-z0-9_.\-]+)\)")


def norm(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def version(item):
    """The version a string starts with, else None."""
    return VERSION.match(item)[0] if isinstance(item, str) and VERSION.match(item) else None


def build(item):
    """A build number as a string: the leading zeros of "0251" are part of the identity."""
    if isinstance(item, bool):
        return None
    if isinstance(item, int) and item >= 100:
        return str(item)
    return item if isinstance(item, str) and re.fullmatch(r"\d{3,6}", item) else None


def single(text):
    """The identity a lone string names: "<version> build<N>" or a version or build string."""
    if match := FORM.fullmatch(text):
        return f"{match[1]} build{match[2]}"
    return version(text)


def identities(node):
    """(model or None, identity) of everything a declaration spells out, in the context of its tuple, dict or string."""
    found = []
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str) and (image := IMAGE.fullmatch(node.value)) and version(image[1]) == image[1]:
            found.append((image[2], single(image[1])))
        elif isinstance(node.value, str) and (identity := single(node.value)):
            found.append((None, identity))
    elif isinstance(node, ast.Tuple) and all(isinstance(item, ast.Constant) for item in node.elts):
        items = [item.value for item in node.elts]
        if len(items) == 3 and version(items[1]) and isinstance(items[0], str) and not version(items[0]):
            third = build(items[2])
            if third:
                found.append((items[0], f"{single(items[1])} build{third}"))
            elif isinstance(items[2], str) and items[2].startswith("patch"):
                found.append((items[0], f"{single(items[1])}-{items[2]}"))
            else:
                found.append((items[0], single(items[1])))
        elif len(items) == 2 and version(items[0]) and build(items[1]):
            found.append((None, f"{single(items[0])} build{build(items[1])}"))
        elif len(items) == 2 and isinstance(items[0], str) and not version(items[0]) and version(items[1]):
            found.append((items[0], single(items[1])))
        else:
            for item in node.elts:
                found += identities(item)
    elif isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
            if (isinstance(key, ast.Constant) and version(key.value) and isinstance(value, ast.Constant)
                    and build(value.value)):
                found.append((None, f"{key.value} build{value.value}"))
            else:
                found += identities(key) if key is not None else []
                found += identities(value)
    else:
        for child in ast.iter_child_nodes(node):
            found += identities(child)
    return found


class Catalogue:
    """The measured identities: the Core table and the builds of every platform of the catalogue, with the platforms that measured them."""

    def __init__(self, platforms, core=(), extra=(), aliases=None):
        self.args = (platforms, core, aliases)
        self.aliases = ALIASES if aliases is None else aliases
        self.names = {key: norm(name) for key, (name, _) in platforms.items()}
        self.scopes = {key: {single(item) for item in builds if single(item)} for key, (_, builds) in platforms.items()}
        self.measured = {}
        for key in platforms:
            for identity in self.scopes[key]:
                self.measured.setdefault(identity, set()).add(key)
        for model, identity in [*core, *((None, item) if isinstance(item, str) else item for item in extra)]:
            self.measured.setdefault(identity, set()).update(self.platforms(model) if model else ())

    def plus(self, identities):
        """The same catalogue with these identities (strings or (model, identity) pairs) measured."""
        return Catalogue(*self.args[:2], extra=identities, aliases=self.args[2])

    def platforms(self, model):
        """The platforms a model of a list stands for: a documented spelling, else the platforms whose name it begins."""
        if model in self.aliases:
            return set(self.aliases[model][0])
        return {key for key, name in self.names.items() if norm(model) and name.startswith(norm(model))}

    def pairs(self, keys):
        """The (platform, identity) pairs measured on these platforms."""
        return {(key, identity) for key in keys for identity in self.scopes[key]}

    def covered(self, model, identity, keys):
        """The pairs of the scope `keys` that an item names: on the platforms of its model, else on every platform of the scope."""
        return {(key, identity) for key in (self.platforms(model) if model else keys)} & self.pairs(keys)


# Builds whose live runs cover identity, interfaces, certificates, collection and the eleven Admin profiles of
# _FORTIADC_LIVE, but not the operations of the other local lists. The local lists of other
# operations must not name them; the connection and Admin profile lists of TESTED_SCOPE must.
PARTLY_MEASURED = {("fortiadc-kvm", "7.6.8 build0711")}
TESTED_SCOPE = ((f"{FT}/identity/tested_builds.py", "CONNECTION"), (f"{FT}/identity/tested_builds.py", "_FORTIADC_LIVE"),
                (f"{AUDIT}/checks_fortiadc.py", "FULL_READ_VERIFIED"))


def catalogue(*, include_pending=False):
    records = json.loads(RECORDS.read_text(encoding="utf-8"))
    pending = PARTLY_MEASURED | {
        (key, build) for device in records["devices"]["rows"] for item in device["firmware"]
        if item.get("awaiting_live") for key, builds in item["builds"].items() for build in builds}
    core = []
    for node in ast.parse(TESTED.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign):
            core += identities(node.value)
    return Catalogue({key: (platform["name"], [build for build in platform.get("builds", ())
                                             if include_pending or (key, build) not in pending])
                      for key, platform in records["platforms"].items()}, core)


def declaration(path, name):
    for node in ast.parse(Path(path).read_text(encoding="utf-8")).body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if any(ast.unparse(target) == name or name in ast.unparse(target).split(", ") for target in targets):
            return node.value
    return None


def problems(value, key, known, exceptions=None, scopes=None, empty=None):
    """What a declaration names that the catalogue does not hold, in the context of the list `key`.

    Each version/build pair is compared as one identity (build as a string, "0253" is not "253"); where the list
    names a model, it must be a platform of the catalogue (by name or ALIASES) and the identity must be measured on
    it. A list without any identity is a problem unless `empty` states why it has none; a list with a documented
    scope is compared with it as (platform, identity) pairs.
    """
    exceptions = EXCEPTIONS if exceptions is None else exceptions
    scopes = SCOPES if scopes is None else scopes
    empty = NO_IDENTITIES if empty is None else empty
    if key in JOINED:
        references = [node.id for node in ast.walk(value) if isinstance(node, ast.Name)]
        if sorted(references) != sorted(JOINED[key]):
            return ["unexpected joined list references"]
    found = identities(value)
    if not found:
        return [] if key in empty else ["names no version or build"]
    result = []
    allowed = set(exceptions.get(key, ((), ""))[0])
    found = [(model, identity) for model, identity in found if identity not in allowed and (model, identity) not in allowed]
    for model, identity in found:
        who = known.measured.get(identity)
        on = known.platforms(model) if model else None
        if model and not on:
            result.append(f"{model} is no platform of the catalogue")
        if who is None:
            result.append(f"{identity} is not measured")
        elif on and not on & who:
            result.append(f"{identity} is not measured on {model}")
    if key in scopes:
        kind, keys = scopes[key]
        named = set()
        for model, identity in found:
            pairs = known.covered(model, identity, keys)
            if not pairs:
                result.append(f"{identity} is outside {', '.join(keys)}")
            named |= pairs
        if kind == "exact":
            result += [f"{identity} of {platform} is missing" for platform, identity in sorted(known.pairs(keys) - named)]
    return sorted(set(result))


def messages(source, name, known, **kwargs):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "local.py"
        path.write_text(source, encoding="utf-8")
        return problems(declaration(path, name), ("local.py", name), known, **kwargs)


def extreme_measurements(known):
    """The literal measurements, before the declaration reuses them by reference."""
    for platform, model in (
            ("exos-vm", "EXOS-VM"), ("x440-g2", "X440G2-12p-10G4"),
            ("exos.5320", "5320-48T-8XE-SwitchEngine"), ("exos.4220", "4220-12P-4X-SwitchEngine"),
            ("fabric_engine.vm", "5520-24T"), ("fabric_engine.5320", "5320-48T-8XE"),
            ("fabric_engine.4220", "4220-12P-4X")):
        for image in known.scopes[platform]:
            # Only the patched X440 image is a model-specific configuration capture.
            yield (None if platform == "x440-g2" and "-patch" not in image else model, image)


def local_extreme_copies(measurements):
    """Find even renamed copies, including the patch of a split version/patch triple."""
    literals = {image for _, image in measurements}
    literals.update(image.split("-", 1)[1] for _, image in measurements if "-patch" in image)
    # Operation evidence stays local. Exclude only the corresponding statements.
    operations = {
        f"{XT}/adapter/backup_exos.py": ("TESTED_BUILDS",),
        f"{XT}/adapter/exos_maintenance.py": ("VERSIONS",),
        f"{XT}/adapter/exos_save.py": ("VERSIONS",),
        f"{XT}/plan/exos.py": ("PORT_ACTION_FIRMWARE", "CLEAR_FIRMWARE", "L3_FIRMWARE", "port_action_support"),
        f"{XT}/plan/exos_services.py": ("VERSIONS",),
        f"{XT}/read/overview/overview_exos.py": ("assemble",),
        "netops-helper/src/netops_helper/triage_health.py": ("EXOS_HEALTH_TESTED", "EXOS_LOG_TESTED"),
        "netops-helper/src/netops_helper/engine.py": ("_locate_firmware",),
    }
    for source in COMPONENTS.glob("netops-*/src/**/*.py"):
        path = source.relative_to(COMPONENTS).as_posix()
        text = source.read_text(encoding="utf-8")
        if path == XT_BUILDS or not any(token in text for token in literals):
            continue
        for statement in ast.parse(text).body:
            name = statement.name if isinstance(statement, ast.FunctionDef) else None
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
                name = ast.unparse(statement.targets[0])
            if name in operations.get(path, ()):
                continue
            for node in ast.walk(statement):
                if isinstance(node, ast.Constant) and node.value in literals:
                    yield path, node.lineno, node.value


class LocalMeasurementListsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.known = catalogue()
        cls.tested = catalogue(include_pending=True)

    def catalogue_for(self, key):
        # Connections and the listed Admin profiles include builds measured only in part or awaiting live evidence.
        return self.tested if key in TESTED_SCOPE else self.known

    def test_partly_measured_builds_have_live_evidence(self):
        records = json.loads(RECORDS.read_text(encoding="utf-8"))
        live = {(key, build) for row in records["evidence"] if "live" in row["kind"]
                for key, builds in row["build"].items() for build in builds}
        self.assertLessEqual(PARTLY_MEASURED, live)

    def test_partly_measured_fortiadc_build_is_only_in_the_tested_scope(self):
        build = "7.6.8 build0711"
        self.assertIn(build, self.tested.scopes["fortiadc-kvm"])
        self.assertNotIn(build, self.known.measured)

    def test_the_inventory_names_77_assignments_in_48_files_and_two_joined_ones(self):
        # 1.0.25: the Fortinet builds of Core tested.py, of live_admin_builds.py (LIVE_8_0_3,
        # OPERATION_BUILDS, the FortiADC entries of BUILDS) and the unused IDENTITIES of the Helper triage_flow,
        # triage_routing and triage_wifi moved to or were replaced by the plugin declaration
        # (plugins/ft/identity/tested_builds.py: four assignments): 77 - 5 + 4 = 76, 48 - 1 + 1 = 48 files.
        # 1.0.26: the FULL_READ_VERIFIED list of the FortiADC audit adds one assignment.
        local = {path: names for path, names in INVENTORY.items() if path != XT_BUILDS}
        for path, names in XT_CONSUMERS.items():
            local[path] = local.get(path, ()) + names
            for name in names:
                with self.subTest(path=path, name=name):
                    value = declaration(COMPONENTS / path, name)
                    self.assertIsNotNone(value)
                    self.assertEqual(identities(value), [], "local copy of an Extreme measurement")
        self.assertEqual((len(local), sum(map(len, local.values()))), (48, 77))
        self.assertEqual(len(JOINED), 2, "the two joined lists")
        for path, names in INVENTORY.items():
            for name in names:
                with self.subTest(path=path, name=name):
                    self.assertIsNotNone(declaration(COMPONENTS / path, name), "the declaration moved or was removed")
        for path, name in JOINED:
            with self.subTest(path=path, name=name):
                self.assertIsNotNone(declaration(COMPONENTS / path, name))
                self.assertNotIn(name, INVENTORY.get(path, ()))

    def test_every_local_list_names_only_measured_identities_or_a_stated_exception(self):
        expected = list(extreme_measurements(self.known))
        tree = ast.parse((COMPONENTS / XT_BUILDS).read_text(encoding="utf-8"))
        # Compare before creating sets of platform pairs: sets would hide duplicates.
        self.assertCountEqual(identities(tree), expected)
        self.assertEqual(list(local_extreme_copies(expected)), [])
        for name, references in (("FE_VERIFIED", ["FE_VM"]),
                                 ("CONNECTION", ["SE_VM", "SE_X440", "SE_UNIVERSAL", "FE_VERIFIED"])):
            with self.subTest(name=name):
                value = declaration(COMPONENTS / XT_BUILDS, name)
                self.assertCountEqual([node.id for node in ast.walk(value) if isinstance(node, ast.Name)], references)
        for path, name in [(path, name) for path, names in INVENTORY.items() for name in names] + list(JOINED):
            with self.subTest(path=path, name=name):
                self.assertEqual(problems(declaration(COMPONENTS / path, name), (path, name), self.catalogue_for((path, name))), [],
                                 "an identity outside the measured ones needs a derived list or an exception")

    def test_joined_list_cannot_drop_a_reference(self):
        for key, reference in (
                ((f"{XT}/disclosure/config_exos_adapter.py", "READ_IDENTITIES"), "TESTED_VM"),
                (("netops-helper/src/netops_helper/triage_health.py", "EXOS_LOG_TESTED"), "EXOS_HEALTH_TESTED")):
            with self.subTest(key=key):
                value = copy.deepcopy(declaration(COMPONENTS / key[0], key[1]))
                for node in ast.walk(value):
                    if isinstance(node, ast.Name) and node.id == reference:
                        node.id = "OTHER"
                self.assertIn("unexpected joined list references", problems(value, key, self.known))

    def test_declared_scopes_exceptions_and_empty_lists_belong_to_a_listed_declaration(self):
        listed = {(path, name) for path, names in INVENTORY.items() for name in names} | set(JOINED)
        for table in (SCOPES, EXCEPTIONS, NO_IDENTITIES):
            self.assertLessEqual(set(table), listed)
        for key, (kind, platforms) in SCOPES.items():
            with self.subTest(key=key):
                self.assertIn(kind, ("exact", "within"))
                self.assertTrue(set(platforms) <= set(self.known.scopes))
        for (path, name), reason in NO_IDENTITIES.items():
            with self.subTest(path=path, name=name):
                self.assertTrue(reason)
                self.assertEqual(identities(declaration(COMPONENTS / path, name)), [], "the list names an identity now")

    def test_an_exception_disappears_when_the_identity_is_measured(self):
        for key, (excepted, reason) in EXCEPTIONS.items():
            with self.subTest(key=key):
                self.assertTrue(reason)
                value = declaration(COMPONENTS / key[0], key[1])
                expected = []
                for item in excepted:
                    model, identity = (None, item) if isinstance(item, str) else item
                    measured = model and identity in self.known.measured
                    expected.append(f"{identity} is not measured" + (f" on {model}" if measured else ""))
                self.assertEqual(problems(value, key, self.known, exceptions={}), sorted(expected))
                self.assertEqual(problems(value, key, self.known.plus(excepted), exceptions={}), [])

    def test_an_invented_or_unmeasured_build_is_found(self):
        source = ("TESTED = (('FortiGate-60F', '7.6.8 build3744'), ('FortiGate-60F', '9.9.9 build1111'))\n"
                  "BUILDS = {('exos', 'x'): ('33.7.1.6-patch1-11', '33.7.1.0')}\n"
                  "CLEAN = (('FortiGate-60F', '7.6.8', 3744), '33.6.1.14')\n")
        self.assertEqual(messages(source, "TESTED", self.known), ["9.9.9 build1111 is not measured"])
        self.assertEqual(messages(source, "BUILDS", self.known), ["33.7.1.0 is not measured"])
        self.assertEqual(messages(source, "CLEAN", self.known), [])

    def test_a_build_of_another_version_is_found_even_when_version_and_build_are_each_measured(self):
        # 7.6.8 is measured (build3744) and build0253 is measured (8.0.3); the pair 7.6.8 build0253 is neither.
        for source in ("TESTED = (('FortiGate-60F', '7.6.8 build0253'),)\n",
                       "TESTED = (('FortiGate-60F', '7.6.8', '0253'),)\n",
                       "TESTED = frozenset({('7.6.8', '0253')})\n",
                       "TESTED = {'7.6.8': '0253'}\n"):
            with self.subTest(source=source):
                self.assertEqual(messages(source, "TESTED", self.known), ["7.6.8 build0253 is not measured"])
        # The build is a string: "253" or the number 253 is not "0253".
        self.assertEqual(messages("TESTED = ('8.0.3 build0253',)\n", "TESTED", self.known), [])
        self.assertEqual(messages("TESTED = ('8.0.3 build253',)\n", "TESTED", self.known), ["8.0.3 build253 is not measured"])
        # An identity measured on another model of the catalogue is not measured on this one.
        self.assertEqual(messages("TESTED = (('FortiGate-60F', '8.0.3 build0253'),)\n", "TESTED", self.known),
                         ["8.0.3 build0253 is not measured on FortiGate-60F"])

    def test_a_removed_measured_item_is_found_where_the_list_has_an_exact_scope(self):
        scope = {("local.py", "TESTED"): ("exact", ("fortigate-60f",))}
        both = "TESTED = (('FortiGate-60F', '7.6.8 build3744'), ('FortiGate-60F', '7.6.9 build3752'))\n"
        self.assertEqual(messages(both, "TESTED", self.known, scopes=scope), [])
        self.assertEqual(messages(both.replace(", ('FortiGate-60F', '7.6.9 build3752')", ""), "TESTED", self.known, scopes=scope),
                         ["7.6.9 build3752 of fortigate-60f is missing"])
        # A narrower scope the role documents is compared with that scope: a measured build of another platform is outside it.
        within = {("local.py", "TESTED"): ("within", ("fortigate-60f",))}
        self.assertEqual(messages(both.replace(", ('FortiGate-60F', '7.6.9 build3752')", ""), "TESTED", self.known, scopes=within), [])
        self.assertEqual(messages("TESTED = ('8.0.3 build0253',)\n", "TESTED", self.known, scopes=within),
                         ["8.0.3 build0253 is outside fortigate-60f"])
        for key, (kind, platforms) in SCOPES.items():
            if kind == "exact":
                with self.subTest(key=key):
                    found = identities(declaration(COMPONENTS / key[0], key[1]))
                    known = self.catalogue_for(key)
                    named = set().union(*(known.covered(model, identity, platforms) for model, identity in found))
                    self.assertEqual(named, known.pairs(platforms))

    def test_a_removed_item_of_one_platform_is_found_where_an_exact_scope_has_two_with_the_same_build(self):
        # Two platforms with the same identity, the list names one of them.
        known = Catalogue({"a": ("Model-A", ("7.6.8 build3744",)), "b": ("Model-B", ("7.6.8 build3744",))})
        scope = {("local.py", "TESTED"): ("exact", ("a", "b"))}
        source = "TESTED = (('Model-A', '7.6.8 build3744'),)\n"
        self.assertTrue(messages(source, "TESTED", known, scopes=scope))
        self.assertEqual(messages(source, "TESTED", known, scopes=scope), ["7.6.8 build3744 of b is missing"])
        both = "TESTED = (('Model-A', '7.6.8 build3744'), ('Model-B', '7.6.8 build3744'))\n"
        self.assertEqual(messages(both, "TESTED", known, scopes=scope), [])
        # An item without a model stands for every platform of the scope.
        self.assertEqual(messages("TESTED = ('7.6.8 build3744',)\n", "TESTED", known, scopes=scope), [])
        # The lists of this tree whose exact scope has two platforms with the same build: one item removed is found.
        # The IOL-L2 item is replaced by a second IOL one, so that the list stays a tuple of two strings.
        for (path, name), item, other, missing in (
                (("netops-admin/src/netops_admin/backup_xe.py", "TESTED"),
                 '"17.18.2 (X86_64BI_LINUX_L2-ADVENTERPRISEK9-M)"', '"17.18.2 (X86_64BI_LINUX-ADVENTERPRISEK9-M)"',
                 "17.18.2 of iol-l2-xe is missing"),
                ((XT_BUILDS, "SE_UNIVERSAL"),
                 '("4220-12P-4X-SwitchEngine", "33.7.1.6-patch1-32"),', "",
                 "33.7.1.6-patch1-32 of exos.4220 is missing"),
                ((XT_BUILDS, "FE_VERIFIED"),
                 '("5320-48T-8XE", "9.3.3.0.GA")', '("4220-12P-4X", "9.3.3.0.GA")', "9.3.3.0.GA of fabric_engine.5320 is missing")):
            with self.subTest(path=path, name=name):
                text = (COMPONENTS / path).read_text(encoding="utf-8")
                self.assertIn(item, text)
                scope = {("local.py", name): SCOPES[(path, name)]}
                self.assertEqual(messages(text, name, self.known, scopes=scope), [])
                self.assertEqual(messages(text.replace(item, other, 1), name, self.known, scopes=scope), [missing])

    def test_a_model_the_catalogue_does_not_know_is_found(self):
        # The identity is measured, the model is a typo.
        self.assertTrue(messages("TESTED = (('FortiGate-60F-TYPO', '7.6.8 build3744'),)\n", "TESTED", self.known))
        self.assertEqual(messages("TESTED = (('FortiGate-60F-TYPO', '7.6.8 build3744'),)\n", "TESTED", self.known),
                         ["FortiGate-60F-TYPO is no platform of the catalogue"])
        self.assertEqual(messages("TESTED = (('FortiGate-60F', '7.6.8 build3744'),)\n", "TESTED", self.known), [])
        # A documented spelling (ALIASES) is a model of the catalogue; a spelling no one documented is not.
        self.assertEqual(messages("TESTED = (('ex9214', '26.2R1.7'),)\n", "TESTED", self.known), [])
        self.assertEqual(messages("TESTED = (('ex4300', '26.2R1.7'),)\n", "TESTED", self.known),
                         ["ex4300 is no platform of the catalogue"])
        self.assertEqual(messages("TESTED = ('17.18.2 (X86_64BI_LINUX_L3-ADVENTERPRISEK9-M)',)\n", "TESTED", self.known),
                         ["X86_64BI_LINUX_L3-ADVENTERPRISEK9-M is no platform of the catalogue"])
        # Every documented spelling names platforms of the catalogue and its source.
        for spelling, (platforms, reason) in ALIASES.items():
            with self.subTest(spelling=spelling):
                self.assertTrue(platforms and set(platforms) <= set(self.known.scopes) and reason)

    def test_an_empty_declaration_is_found_unless_it_states_why(self):
        for source in ("TESTED = ()\n", "TESTED = frozenset()\n", "TESTED = {}\n", "TESTED = (REFERENCE,)\n"):
            with self.subTest(source=source):
                self.assertEqual(messages(source, "TESTED", self.known), ["names no version or build"])
        self.assertEqual(messages("TESTED = ()\n", "TESTED", self.known, empty={("local.py", "TESTED"): "empty on purpose"}), [])


if __name__ == "__main__":
    unittest.main()
