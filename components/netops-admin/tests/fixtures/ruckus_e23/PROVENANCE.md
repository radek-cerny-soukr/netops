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

## Measured answers of `bss-minrate`

The parts of `cli_bss_minrate.out` and `show_wlan_bss_minrate.out` before the heading `===== WLAN tuning =====` were
captured on 2026-12-25 on a Ruckus R610 with Unleashed
200.15.6.212 build 27, on one new WLAN whose service stayed disabled and which was deleted afterwards. The first file is
the transcript of six changes, each in its own session: `bss-minrate 5.5`, `12` and `2`, each followed by
`no bss-minrate`. The second file holds the three lines of the listing `show wlan all` that these changes touched, read in a
separate session after each change; every other line of that WLAN and of the other WLANs stayed the same.

DERIVED: the name of the WLAN was replaced by `netops-minrate-test`, carriage returns were removed, and the headings
(`===== after <line> =====`) of the second file were added. Other rates were not tried.

## Measured answers of the WLAN tuning lines

The parts of both files after the heading `===== WLAN tuning =====` were captured on 2026-12-25 on the same AP and firmware, on two new WLANs
whose service stayed disabled and which were deleted afterwards. The first file is the transcript of 24 sessions with
`band-balancing`, `load-balancing`, `ofdm-only`, `bss-minrate` and `directed-threshold`, with accepted and with refused lines;
a refused session was left with `abort`. The second file holds the lines of `show wlan all` that each session changed
(`-` before, `+` after), read in a separate session; a heading without lines means that nothing changed. The first twelve
sessions ran on one WLAN, the other twelve on the second one. Both started with the values of a new WLAN.

DERIVED: the names of the WLANs were replaced by `netops-tuning-test`, carriage returns were removed, and the headings
(`===== <typed lines> =====`) were added. The creation and the deletion of the WLANs are not part of the files. Not
measured: `ofdm-only` on a WLAN with `bss-minrate` 2 or 12 or with `ofdm-only` already enabled, and `bss-minrate 2` with
`ofdm-only`.
