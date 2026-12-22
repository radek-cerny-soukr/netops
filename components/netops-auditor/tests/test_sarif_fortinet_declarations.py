"""Every Fortinet system of the Auditor declares both SARIF device projections.

`sarif._project_device` asks the native registry for `sarif.device_properties` (run) and `sarif.merged_device`
(merge-sarif). A native platform without the operation keeps the role's projection, which is the path of Extreme.
A Fortinet system that lost one declaration would take that path silently, so the declarations are checked here.
"""

from netops_core.api import Family
from netops_core.domain import Operation, Role

from netops_auditor.plugin_host import native_registry

PROJECTIONS = ("sarif.device_properties", "sarif.merged_device")


def fortinet_auditor_systems(view):
    return {system.name for plugin in view.plugins if plugin.id is Family.FORTINET
            for system in plugin.systems if system.role_keys.auditor is not None}


def test_the_fortinet_auditor_systems_are_known():
    assert fortinet_auditor_systems(native_registry()) == {"fortios", "fortiadc", "fortiswitch"}


def test_every_fortinet_auditor_system_declares_both_sarif_projections():
    view = native_registry()
    declared = {(os, name) for os in fortinet_auditor_systems(view) for name in PROJECTIONS
                if Operation(Role.AUDITOR, os, name) in view.operations}
    assert declared == {(os, name) for os in ("fortios", "fortiadc", "fortiswitch") for name in PROJECTIONS}
