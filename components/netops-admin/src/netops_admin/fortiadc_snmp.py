"""Reversible FortiADC authPriv users with a verified polling path."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv4Interface
import re

from netops_admin import fortios_secrets
from netops_admin.errors import Rejected

SECTION = "system snmp user"
TABLE = SECTION + "/lifecycle"
SLOTS = ("auth-pwd", "priv-pwd")
DEFAULTS = {"status": "enable", "security-level": "authpriv",
            "auth-proto": "sha256", "priv-proto": "aes", "queryport": "161"}
OID = "1.3.6.1.2.1.1.3.0"
HEX_TAG = re.compile(r"[0-9a-f]{64}")
SSH_SOURCE = re.compile(r"\bcli (\S+) [^\n]*?\bSSH\(([^()]+)\)")


def refusal(message, code="secret_readback_unverified"):
    return Rejected([message], reason_codes=[code])


def references(changes):
    refs = {name: changes.pop(name + "-ref", None) for name in SLOTS}
    if not all(refs.values()) or len(set(refs.values())) != len(SLOTS):
        raise refusal("SNMPv3 requires two distinct vault references", fortios_secrets.REF_UNUSABLE)
    return refs


def valid_manager(address):
    if not isinstance(address, str):
        return False
    try:
        ip = IPv4Address(address)
    except (ValueError, TypeError):
        return False
    return not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved)


def render_create(key, manager, refs):
    secrets = ['set %s "%s"' % (name, fortios_secrets.placeholder(refs[name])) for name in SLOTS]
    return [
        "config " + SECTION, 'edit "%s"' % key,
        "set security-level authpriv", "set auth-proto sha256", "set priv-proto aes",
        *secrets, "set status enable", "config host", "edit 1", "set ip " + manager + "/32",
        "next", "end", "next", "end",
    ]


def _state(attributes, address, *, full):
    if set(attributes) - (DEFAULTS.keys() | set(SLOTS)):
        return None
    required = set(DEFAULTS) if full else {"security-level", "auth-proto"}
    if not required <= attributes.keys() or any(
            attributes.get(name, expected) != expected for name, expected in DEFAULTS.items()):
        return None
    if not all(re.fullmatch(r"ENC \S+", attributes.get(name, "")) for name in SLOTS):
        return None
    try:
        interface = IPv4Interface(address)
    except (ValueError, TypeError):
        return None
    if interface.network.prefixlen != 32 or not valid_manager(str(interface.ip)):
        return None
    return {"manager": str(interface.ip)}


def scoped_state(key, attributes, rows):
    prefix = (("config", SECTION), ("edit", key))
    host = (*prefix, ("config", "host"))
    row = (*host, ("edit", "1"))
    nested = [(path, line) for path, line in rows if path[:2] == prefix and len(path) > 2]
    if len(nested) != 5:
        return None
    address = nested[2][1].removeprefix("set ip ")
    if nested != [(host, "config host"), (row, "edit 1"), (row, "set ip " + address),
                  (row, "next"), (host, "end")]:
        return None
    if any(path == prefix and line.startswith("unset ") for path, line in rows):
        return None
    return _state(attributes, address, full=False)


def full_state(node):
    if node.entries or set(node.sub) != {"host"}:
        return None
    hosts = node.section("host")
    if hosts.attrs or hosts.sub or set(hosts.entries) != {"1"}:
        return None
    host = hosts.entries["1"]
    if host.sub or host.entries or set(host.attrs) != {"ip"}:
        return None
    if any(attr.unset or not attr.values for attr in node.attrs.values()):
        return None
    return _state({name: node.value(name) for name in node.attrs}, host.value("ip"), full=True)


def valid_plan(plan):
    data = plan.get("fortiadc_snmp")
    if (plan["platform"], plan["table"]) != ("fortiadc", TABLE):
        return "fortiadc_snmp" not in plan
    if not isinstance(data, dict) or set(data) != {"refs", "tags"} or plan["op"] not in ("create", "delete"):
        return False
    refs, tags = data["refs"], data["tags"]
    if not all(isinstance(item, dict) and set(item) == set(SLOTS) for item in (refs, tags)):
        return False
    if not all(isinstance(value, str) and fortios_secrets.REFERENCE.fullmatch(value) for value in refs.values()):
        return False
    if len(set(refs.values())) != len(SLOTS) or not all(
            isinstance(tag, str) and HEX_TAG.fullmatch(tag) for tag in tags.values()):
        return False
    side = "after" if plan["op"] == "create" else "before"
    state = plan["predicted"][side]
    return (isinstance(state, dict) and set(state) == {"manager"} and valid_manager(state["manager"])
            and plan["predicted"]["before" if side == "after" else "after"] is None
            and plan.get("endpoint_impact") == plan["key"])


def bind_bundle(access, plan, tag_key, *, previous=None):
    """Load each secret once and keep it only in the held access object."""
    from netops_admin.profiles import find_profile

    data = plan["fortiadc_snmp"]
    profile = find_profile(plan["platform"], plan["table"], plan["firmware"])
    slots = fortios_secrets.references(profile)
    bundle = fortios_secrets.SecretBundle.load(
        access, {field: (entry, slots[field]) for field, entry in data["refs"].items()})
    try:
        bundle.check_public_lines(plan["commands"] + plan["inverse"])
        bundle.check_public_values((plan["request_id"], plan["device"], *data["refs"].values()))
    except fortios_secrets.SecretUnusable:
        raise refusal("a vault value occurs in a public SNMPv3 plan field", fortios_secrets.REF_UNUSABLE) from None
    tags = bundle.tags(tag_key)
    if (data.get("tags", tags) != tags
            or (previous is not None and previous.get("fortiadc_snmp", {}).get("tags") != tags)):
        raise refusal("the SNMPv3 vault references changed since the approved operation", "secret_object_changed")
    data["tags"] = tags
    access.secret_bundle = bundle
    return bundle


def require_polling_path(access, device, state):
    from netops_admin import fortiadc
    from netops_admin.access import AccessError

    manager = state["manager"]
    try:
        address = str(IPv4Address(device.address))
        agent = access.query("get system snmp sysinfo")
    except (ValueError, OSError, AccessError, Rejected):
        raise refusal("the SNMPv3 agent status could not be read", "fortiadc_snmp_agent_unavailable") from None
    if fortiadc.cli_error(agent) or re.findall(r"(?m)^[ \t]*status[ \t]*:[ \t]*(\w+)[ \t]*\r?$", agent) != ["enable"]:
        raise refusal("the FortiADC SNMP agent must be enabled", "fortiadc_snmp_agent_unavailable")
    try:
        processes = access.query("diagnose system ps")
    except (OSError, AccessError, Rejected):
        raise refusal("the SNMPv3 manager source could not be read", "fortiadc_snmp_manager_source") from None
    sources = {source for login, source in SSH_SOURCE.findall(processes) if login == access.credential.login}
    if sources != {manager} or fortiadc.cli_error(processes):
        raise refusal("all visible SSH sources for the write login must match the SNMPv3 manager",
                      "fortiadc_snmp_manager_source")
    return address


def require_discovery(address):
    if not _run_probe(_discover, address):
        raise refusal("the FortiADC SNMPv3 discovery report was not received on UDP/161",
                      "fortiadc_snmp_agent_unavailable")


async def _discover(address):
    from pysnmp.entity.rfc3413.cmdgen import GetCommandGenerator
    from pysnmp.hlapi.v3arch.asyncio import ContextData, SnmpEngine, UdpTransportTarget, UsmUserData
    from pysnmp.hlapi.v3arch.asyncio.lcd import CommandGeneratorLcdConfigurator
    from pysnmp.proto import errind

    engine = SnmpEngine()
    try:
        transport = await UdpTransportTarget.create((address, 161), timeout=2, retries=1)
        context = ContextData()
        target, _ = CommandGeneratorLcdConfigurator().configure(
            engine, UsmUserData("discovery"), transport, context.contextName)
        result = asyncio.get_running_loop().create_future()

        def received(_engine, _handle, error, _status, _index, _values, _context):
            if not result.done():
                result.set_result(error == errind.unknownEngineID)

        # Stop after the RFC 3414 discovery report, before PySNMP retries as a named user.
        GetCommandGenerator(discoveryRetries=0).send_varbinds(
            engine, target, context.contextEngineId, context.contextName, (), received)
        return await result
    finally:
        engine.close_dispatcher()


async def _poll(address, user, bundle):
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, UsmUserData,
        USM_AUTH_HMAC192_SHA256, USM_PRIV_CFB128_AES, UdpTransportTarget, get_cmd,
    )
    from pysnmp.proto.rfc1902 import TimeTicks

    engine = SnmpEngine()
    try:
        transport = await UdpTransportTarget.create((address, 161), timeout=2, retries=1)
        error, status, _, values = await get_cmd(
            engine, UsmUserData(user, authKey=bundle._value_for(SLOTS[0]), privKey=bundle._value_for(SLOTS[1]),
                                authProtocol=USM_AUTH_HMAC192_SHA256, privProtocol=USM_PRIV_CFB128_AES),
            transport, ContextData(), ObjectType(ObjectIdentity(OID)), lookupMib=False)
        return (not error and not status and len(values) == 1
                and values[0][0].prettyPrint() == OID and isinstance(values[0][1], TimeTicks))
    finally:
        engine.close_dispatcher()


def _run_probe(probe, *args):
    def run():
        async def bounded():
            return await asyncio.wait_for(probe(*args), timeout=12)

        return asyncio.run(bounded())

    try:
        # FastMCP may call the synchronous tool from its own event loop.
        with ThreadPoolExecutor(max_workers=1) as worker:
            return worker.submit(run).result()
    except Exception as exc:
        raise refusal("the FortiADC SNMPv3 probe failed internally (%s)" % type(exc).__name__,
                      "fortiadc_snmp_probe_failed") from None


def prove_credentials(access, plan):
    """Require a successful authenticated and encrypted sysUpTime reply from the enrolled device."""
    if not _run_probe(_poll, access.device.address, plan["key"], access.secret_bundle):
        raise refusal("the FortiADC SNMPv3 credentials could not be verified")
