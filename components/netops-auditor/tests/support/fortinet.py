"""Access the Fortinet checks through the Auditor's static registry."""
# Fixture construction and parser instrumentation need the underlying plugin modules.
from netops_core.plugins.ft.audit import fortiadc_audit, fortiadc_certificates
from netops_core.plugins.ft.identity import fortios as l1_fortios

from netops_auditor.plugin_host import capability

checks_fortiadc = capability("checks_fortiadc", "fortiadc")
checks_fortios = capability("checks_fortios", "fortios")
