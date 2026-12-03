# Ruckus Unleashed E23 fixtures

`vendor_cli_reference.txt` is a text excerpt of the official RUCKUS Unleashed 200.15 Command Line Interface Reference
Guide as published on the vendor documentation site (retrieved 2026-12-02). Each page keeps its heading line
(`===== <page> =====`) and its source address (`URL: https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/...`).
Pages: Configure WLAN Settings Commands (band-balancing, load-balancing, bss-minrate, ofdm-only, directed-threshold and
their `no` forms), Radio 2.4/5 GHz Commands, Configure Admin Commands and the admin `show`, Configure User Commands,
`user`, `aaa`, `system`, SNMPv2 Commands with `snmpv2`, `no snmpv2`, its `show` and `snmpv2-trap`, SNMPv3 Commands with
`snmpv3`, General Debug Commands with `restore`, `reboot` and `restart-ap`.

DERIVED: the example addresses of the guide were replaced by RFC 5737 addresses (`192.0.2.x`, `198.51.100.x`), the
example MAC address by `00:00:5e:00:53:01`, the example contact URL by `https://support.example.com/contact` and the
example location by `site-location01`. Line breaks are those of the page text; nothing else was changed.

The tests use the excerpt to show that every answer of the simulated device (`tests/fake_ruckus_e23.py`) is printed by
the guide, except the two answers the guide shows no example for (loading an existing AAA entry and leaving
`config-sys`), and that the operations Admin refuses have no syntax in it. The listings of the simulated device are the
measured ones of `ruckus_wireless_wlans` and the Helper fixtures `ruckus_wireless_network_services/show_config.out` and
`ruckus_wireless_inventory/show_ap_all.out`.
