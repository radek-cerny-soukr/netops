# Ruckus R610, Unleashed 200.15.6.212.27

The Ethernet and client lists were read via OpenSSH in a PTY on 2026-11-27.

- `ethinfo.out` preserves the port, link, speed and MAC fields from `show ethinfo`.
- `clients.out` preserves the client, AP, BSSID, IP, hostname, WLAN, VLAN and radio fields from `show current-active-clients all` where present. The independent CLI read and the preceding Helper capture each counted 12 distinct stations.
- The fixture anonymizer replaced MACs, addresses, hostnames and WLAN names. Only the fields needed for replay were retained.
