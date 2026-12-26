"""What the Extreme platforms add to the `run` and `collect` commands of the Auditor.

The shared order of both commands is in the role (`netops_auditor.cli`), which asks here at its steps. `platform` is
the catalogue key: exos or fabric-engine."""
from __future__ import annotations

from netops_core import firmware_warnings, tested
from netops_core.rules import POLICY_NOT_CONFIGURED
from netops_core.ssh_collection import CHANNEL_SSH

PLATFORM_EXOS = "exos"
PLATFORM_FABRIC_ENGINE = "fabric-engine"

# The policy is loaded before the credential, because its intent selects the reads of the collection.
policy_before_login = frozenset({PLATFORM_EXOS})
# The collection takes the platform of the inventory entry.
inventory_platform = frozenset({PLATFORM_FABRIC_ENGINE})
# The collection is told that it is delegated.
delegated_option = frozenset({PLATFORM_FABRIC_ENGINE})
# An incomplete read keeps its captured bytes.
raw_when_incomplete = frozenset({PLATFORM_EXOS, PLATFORM_FABRIC_ENGINE})
# The policy is evaluated over the tree of the collection.
tree_policy = frozenset({PLATFORM_FABRIC_ENGINE})
# The sections are those of the collection, not the sections of a configuration parser.
collected_sections = frozenset({PLATFORM_FABRIC_ENGINE})
# The report of a collection lists the state of every section.
reported_sections = frozenset({PLATFORM_FABRIC_ENGINE})


def optional(platform, rule_id, reason, policy):
    """Whether the rule is optional: a Fabric Engine rule without its policy."""
    return platform == PLATFORM_FABRIC_ENGINE and reason == POLICY_NOT_CONFIGURED


def identity_fields(platform, snapshot):
    """The identity of the device in the report of a collection."""
    if platform == PLATFORM_FABRIC_ENGINE and snapshot.metadata is not None:
        return snapshot.metadata.auxiliary.get("identity")
    if platform == PLATFORM_EXOS and snapshot.channel == CHANNEL_SSH:
        # the identity read of the collection (show version, show switch for the model) as
        # the Core firmware warning observed it, like the identity of Fabric Engine and Ruckus.
        version = firmware_warnings.observed_version(snapshot.device)
        if version:
            model = firmware_warnings.observed_model(snapshot.device)
            return dict(model=model, version=version,
                        firmware_support=tested.device_firmware("exos", version, model))
    return None


def readback_rules(platform, metadata, rules):
    """The rules that an EXOS snapshot without a readable configuration can still evaluate; None in other cases."""
    if (platform == PLATFORM_EXOS and metadata is not None
            and metadata.integrity_reason == "permission-denied"):
        # Only checks whose evidence comes entirely from independent operational reads.
        return [rule for rule in rules
                if rule.check in ("exos_saved_configuration", "exos_poe_admin_state")]
    return None
