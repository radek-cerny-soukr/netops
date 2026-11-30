## What's new in 1.0.13

This version updates runtime dependencies, adds the `network_overview` Helper tool, Auditor rules for Cisco IOS/IOS XE, NX-OS, Arista EOS and Juniper Junos, FortiOS Admin tables for DHCP servers and ranges, DNS, syslog, service groups, schedules, IPv6 addresses and address groups and IPv6 static routes, and a configurable memory limit; every Admin apply requires the approved preview hash, and Admin profiles require live evidence. Admin returns `profile_not_measured` on every firmware for the PoE cycle on FortiOS, IOS, IOS XE, EOS and Junos, persistent PoE on IOS, IOS XE and Junos, MLAG peer settings on EOS and ExtremeXOS, the ExtremeXOS global jumbo frame size and NTP process state, and the Junos SRX profiles for address books, destination NAT pools and rules, source NAT rules, security policies and zones. [Disabled Admin profiles](docs/admin-configuration.md#live-verification-required-for-admin-profiles) · [Release notes](release/notes-1.0.13.md) · [Changelog](CHANGELOG.md)

## Releases and upgrades

Restore a backup of a 1.0.12 instance into a clean 1.0.13 installation. For the upgrade from 1.0.12 to 1.0.13, re-enroll every Admin device (`admin enroll`) before making changes with Admin. The updated Admin profiles invalidate the binding of the restored enrollment. [Upgrade and rollback](docs/quickstart-1.0.md#upgrade-from-the-previous-release)

