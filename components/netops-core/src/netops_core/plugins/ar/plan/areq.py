"""EOS inventory, profile, readiness and request rules."""

config__EOS_BOOT_WAIT_SECONDS = 900
config__ACCOUNT_LIST_PLATFORMS = ("eos",)


def config__device(data, _require):
    _require("eos_boot_wait_seconds" not in data or data["platform"] == "eos",
             "eos_boot_wait_seconds is an EOS field", field="config.devices[].eos_boot_wait_seconds", code="platform")


def config__boot_wait(data, _integer):
    return _integer(data.get("eos_boot_wait_seconds", config__EOS_BOOT_WAIT_SECONDS),
                    "eos_boot_wait_seconds", 60, 1800, field="config.devices[].eos_boot_wait_seconds")


def profiles__SECRET_ALPHABETS():
    from . import eos_identity

    return {"eos-ed25519-key": eos_identity.PUBLIC_KEY}


def profiles__secret_value_valid(attribute, value):
    from . import eos_identity

    return attribute.alphabet != "eos-ed25519-key" or eos_identity.public_key(value)


def profiles__parse_profile(data):
    return (data["platform"], data["table"]) == ("eos", "syslog-host")


def profiles__account_key():
    from . import eos_identity

    return eos_identity.KEY


def profiles__secret_update(data):
    from . import eos_snmp_user

    return (data["platform"], data["table"]) == ("eos", eos_snmp_user.TABLE)


def profiles__check_secret_profiles(platform, table, writes, RegistryError):
    from . import eos_snmp_user

    if (platform, table) == ("eos", eos_snmp_user.TABLE):
        if writes != tuple(sorted(eos_snmp_user.SLOTS)):
            raise RegistryError("EOS SNMPv3 users require both secret slots")
        return True
    return False


readiness__IDENTITY_PROBES = {"eos": ("interface", "Ethernet1")}


def readiness__clear_versions():
    from ..adapter import eos_clear

    return {"eos": ("clear", eos_clear.FIRMWARE)}


# eos switchport admin: EOS stores a port description literally with any printable character, diacritics included
# (measured on cEOS 4.36.1F); '?' opens the CLI help and is refused like control characters and outer spaces
request__UNICODE_TEXT = {("eos", "description")}


def request__allowed_vlans(platform, name):
    return platform == "eos" and name == "allowed-vlans"


def request__canonical_value(value, vlan_numbers, vlan_text):
    return vlan_text(vlan_numbers(value))
