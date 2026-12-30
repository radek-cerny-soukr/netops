"""Admin bindings for the registered Fortinet execution adapters and optional libraries."""

from functools import cache, wraps
from inspect import signature

from . import plugin_host


class _Execution:
    """Keep adapter identity for dispatch. Resolve the host and the session only at call time."""

    def __init__(self, module, platform):
        self.module = module
        self.platform = platform
        self.declarations = plugin_host.exports(module, platform)

    @cache
    def __getattr__(self, name):
        function = getattr(self.declarations, name)
        if isinstance(function, type) or not callable(function):
            return function
        parameters = tuple(signature(function).parameters)
        readers = [(parameters.index(key), key) for key in ("access", "peer") if key in parameters]

        @wraps(function)
        def invoke(*args, **kwargs):
            session = None
            for index, key in readers:
                value = args[index] if index < len(args) else kwargs.get(key)
                if key == "access":
                    session = value
                if index < len(args):
                    args = (*args[:index], plugin_host.as_api(value), *args[index + 1:])
                elif key in kwargs:
                    kwargs[key] = plugin_host.as_api(value)
            call = function
            if "host" in parameters:
                if name.startswith("_"):
                    kwargs["host"] = plugin_host.host()
                else:
                    device = getattr(session, "device", None)
                    plan = _dispatch.execution_plan(self.module)
                    adapter = plugin_host.plugin_call("execution", self.platform, plan,
                                                      target=getattr(device, "name", "admin"), device=device,
                                                      session=session)
                    call = getattr(adapter, name)
            result = call(*args, **kwargs)
            return plugin_host.to_role(result) if isinstance(result, Exception) else result
        return invoke


_dispatch = plugin_host.family_layer("fortios", "adapter.dispatch_fortinet")
exec_fortios = _Execution("exec_fortios", "fortios")
exec_schema_fortios = _Execution("exec_schema_fortios", "fortios")
exec_fortiadc = _Execution("exec_fortiadc", "fortiadc")
PromptSpec = exec_fortios.PromptSpec
Readback = plugin_host.family_layer("fortios", "adapter.change_fortinet").Readback

fortiadc_ha_action = plugin_host.exports("fortiadc_ha_action", "fortiadc")
fortiadc_maintenance = plugin_host.exports("fortiadc_maintenance", "fortiadc")
fortiadc_snmp = plugin_host.exports("fortiadc_snmp", "fortiadc")
certificates = plugin_host.exports("fortiadc_certificate_import", "fortiadc")


def __getattr__(name):
    """Forward earlier imports until callers in other batches have switched to the live bindings."""
    if name == "SWITCH_INFO":
        return exec_fortios.SWITCH_INFO
    if name in _dispatch.ADC_EXECUTION_EXPORTS:
        return plugin_host.exports(name, "fortiadc")
    raise AttributeError(name)


def adc_step(name, access, **arguments):
    device = getattr(access, "device", None)
    return plugin_host.plugin_call(name, "fortiadc", dict(access=plugin_host.as_api(access), **arguments),
                                   target=getattr(device, "name", "admin"), device=device, session=access)


def snmp_library():
    from pysnmp.entity.rfc3413.cmdgen import GetCommandGenerator
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, UsmUserData,
        USM_AUTH_HMAC192_SHA256, USM_PRIV_CFB128_AES, UdpTransportTarget, get_cmd,
    )
    from pysnmp.hlapi.v3arch.asyncio.lcd import CommandGeneratorLcdConfigurator
    from pysnmp.proto import errind
    from pysnmp.proto.rfc1902 import TimeTicks

    return fortiadc_snmp.SnmpLibrary(SnmpEngine, UdpTransportTarget, ContextData, UsmUserData,
                                     GetCommandGenerator, CommandGeneratorLcdConfigurator, errind.unknownEngineID,
                                     ObjectIdentity, ObjectType, USM_AUTH_HMAC192_SHA256, USM_PRIV_CFB128_AES,
                                     get_cmd, TimeTicks)


def crypto():
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization

    return certificates.CertificateCrypto(x509, hashes, serialization, UnsupportedAlgorithm)


def import_certificate(runtime, device, name, certificate_path, key_path, confirm=None):
    return plugin_host.plugin_call("certificate-import", "fortiadc",
                                   dict(runtime=runtime, device=device, name=name, certificate_path=certificate_path,
                                        key_path=key_path, confirm=confirm), target=device.name, device=device)
