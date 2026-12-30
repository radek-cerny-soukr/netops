"""Switch Engine (EXOS) and Fabric Engine rules of the Admin profiles, the inventory and the request.

The role keeps the order of the checks and asks for a rule by its name at a fixed point. What a rule needs of the
role arrives as a parameter; `layer` is the role's access to a layer module of this plugin, whose errors it converts."""

from __future__ import annotations

from importlib import resources
import json
import re

from netops_core.api import Rejected, VALUE_INVALID
from netops_core.changeset import refuse

from . import exos, exos_aaa, membership

PLATFORMS = frozenset(("exos", "fabric_engine"))
# The properties below name the platforms they hold for.
# The inventory: the enrolled host public key (with the name in a refusal), the isolated keys, a safeguard in whole
# minutes and the accounts that the account table may write.
HOST_KEY_REQUIRED = {"fabric_engine": "Fabric Engine"}
ISOLATED_KEYS = frozenset(("fabric_engine",))
MINUTE_SAFEGUARD = frozenset(("fabric_engine",))
MANAGED_ACCOUNTS = frozenset(("exos",))
# The profiles: the save table, tables without attributes, secrets from the vault that an update may write as well,
# tables that belong to a registered domain adapter.
SAVE_PROFILE = frozenset(("fabric_engine",))
EMPTY_ATTRIBUTES = frozenset(("fabric_engine",))
VAULT_PROFILES = frozenset(("exos", "fabric_engine"))
SECRET_UPDATE = frozenset(("exos", "fabric_engine"))
DOMAIN_PROFILES = frozenset(("fabric_engine",))
# The tested builds are listed by the hardware model.
MODEL_SUPPORT = frozenset(("exos",))
EXOS_EVIDENCE_BUILD = re.compile(r"([0-9]+(?:\.[0-9]+){3})-patch[0-9]+(?:-[0-9]+)?")
# The builds that belong to the profile version they extend.
EVIDENCE_BUILDS = {"exos": EXOS_EVIDENCE_BUILD}


# The profiles ------------------------------------------------------------------------------

def profile_directory(layer):
    return resources.files(layer("plan")) / "profiles"


def check_secret_writes(platform, table, writes, *, error):
    """Whether the family decides about the secret slots of this table; a wrong set of slots is refused."""
    if platform == "exos":
        declared = tuple(sorted(exos_aaa.SECRET_TABLES.get(table, ())))
        if writes != declared:
            raise error("profile exos %r: its secret-ref attributes write %s, exos_aaa declares %s"
                        % (table, ", ".join(writes) or "none", ", ".join(declared) or "none"))
        return True
    return False


def fabric_engine_domains(layer):
    """Load the registered adapters after the shared profile types are defined."""
    fabric_engine_services = layer("plan.fabric_engine_services")
    fabric_engine_accounts = layer("plan.fabric_engine_accounts")
    fabric_engine_fabric = layer("plan.fabric_engine_fabric")

    fabric_engine_l2 = layer("plan.fabric_engine_l2")
    fabric_engine_l3 = layer("plan.fabric_engine_l3")

    yield from (fabric_engine_l2, fabric_engine_l3, fabric_engine_fabric,
                fabric_engine_services, fabric_engine_accounts)


def fabric_engine_domain(table, *, layer, error):
    """A domain advertises its profile tables as keys in ADMIN_PROFILES."""
    matches = [domain for domain in fabric_engine_domains(layer) if table in getattr(domain, "ADMIN_PROFILES", ())]
    if len(matches) > 1:
        raise error("multiple Fabric Engine domain adapters for %s" % table)
    return matches[0] if matches else None


# The request -------------------------------------------------------------------------------

def fabric_engine_restore_request(device, candidate, reason, user_request, request_id, *, parse_request):
    """Create the local operator request. The runtime binds the sealed archive to its preview separately."""
    request = parse_request(json.dumps(dict(device=device, table="fabric-engine-restore", op="update",
                                            key=candidate, changes={}, reason=reason, user_request=user_request,
                                            request_id=request_id)).encode("utf-8"))
    return request


def canonical_address(platform, name, value):
    """The canonical form of an address attribute; None for any other attribute."""
    if platform == "exos" and name in ("gateway", "virtual-ip", "ipv6-address"):
        # switch ip routing: a route gateway, a VRRP virtual address and a VLAN IPv6 address in their canonical form
        return exos.canonical_address(name, value)
    return None


def canonical_name_list(platform, name, value):
    """The text of a list with its own name syntax; None leaves the list to the common check."""
    if platform == "exos" and name in ("tagged-ports", "untagged-ports", "members", "ports"):
        PORT_NUMBER = membership.PORT_NUMBER
        if (not isinstance(value, list) or len(value) > 128
                or not all(isinstance(item, str) and PORT_NUMBER.fullmatch(item) for item in value)
                or len(value) != len(set(value))):
            raise Rejected(["attribute %s must be a list of distinct port numbers or slot:port values" % name],
                           reason_codes=[VALUE_INVALID])
        return " ".join(sorted(value))
    return None


def check_changeset(platform, index):
    if platform == "fabric_engine":
        raise refuse("changeset_step_not_returnable",
                     "Fabric Engine requires standalone safeguard and persistence approvals", index=index)


def running_only(platform, table, *, running_tables):
    return platform == "exos" and table in running_tables()
