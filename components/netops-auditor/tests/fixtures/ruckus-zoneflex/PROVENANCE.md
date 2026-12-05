# ZoneFlex 7055 Solo CLI replay

Firmware `104.0.0.0.1347`. The 122 command frames come from the independent
CLI read before the Auditor mutation scenarios on December 4, 2026 UTC.
The capture removed credential values in memory and ran
`netops-helper/tests/support/anonymize_fixture.py` before export. Command
echo, success seal and prompt delimiters were reconstructed as the fake
SSH client's standard terminal framing. SNMP agent state variants and
transport failure variants in the tests are synthetic.
