# Ruckus Unleashed management and WLAN excerpts

Source device was a physical access point running Unleashed 200.15.6.212 build 27.
These are targeted excerpts of `show user all`, `show role all`, `show config`, and `show wlan name <name>`.
The anonymizer in Helper's `tests/support/anonymize_fixture.py` replaced the user and IPv4 address.
The local user password field and the trap community were redacted at capture. Tests insert a fictional community from their vault.
The hostname, administrator login, WLAN name and all unused fields were omitted.

## Source observations on 200.15.6.212 build 27

These observations support replay. Live Admin results are documented in the [Ruckus Unleashed Admin configuration](../../../../../docs/admin-configuration.md#ruckus-unleashed-wlan-tuning-management-access-monitoring-and-maintenance-1016).

The product Admin confirmed create and undo for the first IPv4 SNMPv2 trap receiver, with matching configuration
hashes. The receiver configuration enables traps. Separate SNMP GET and SET requests verified the six AP
event switches and restored their baseline. The packet capture received the control probes and zero AP
notifications. The physical run verified receiver configuration and event switches.
A separate WLAN round trip measured 802.11k neighbor reports, multicast filtering and SmartRoam readback,
including preservation of the roam factor when disabled. The device refused FT roaming for the tested security mode.
The same controller provided the system and AP inventory reads used by the firmware preflight replay.

The earlier local-user run proved a physical write and removal by compensation after the controller masked the
password in both user listings. In the follow-up, the role listing reported administration `Disallowed` for Default
and `Allowed` for a temporary Monitoring role. With masked password readback, the Default account returned to the
login prompt. The Monitoring account received `ruckus>` in a separate SSH/CLI session. Both temporary users and the
role were removed, with matching before and after hashes. Replay uses a synthetic `Allowed` variant of the role fixture
and exercises successful login, refusal and password rotation. The Admin follow-up confirmed create and undo
for both roles. Create for Monitoring included the new-account login. Create for Default confirmed the user fields.
