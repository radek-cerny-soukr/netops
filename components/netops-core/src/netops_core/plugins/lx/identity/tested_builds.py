"""Linux evidence in release order, also read as plain data by release tooling: no connection build is listed yet.

ADMIN names the operations with a live Admin record by (system and exact version, network manager); an operation of a
service names the service after @. Each entry is recorded in release/support-evidence.json (linux.admin.*) or, from
NetOps 1.0.27, in the measurements of release/support-records.json. All of them were measured on virtual machines.
"""

CONNECTION = {}

_NETWORK = ("ip-address:create", "ip-address:delete", "vlan:create", "vlan:delete", "static-route:create",
            "static-route:delete")
_TIMESYNCD = ("ntp-server:create@timesyncd", "ntp-server:delete@timesyncd")
_CHRONY = ("ntp-server:create@chrony", "ntp-server:delete@chrony")
_SYSLOG = ("syslog-host:create", "syslog-host:delete")
_ACCOUNTS = ("local-user:create", "local-user:update", "ssh-key:create", "ssh-key:delete")
_FIREWALL = ("firewall-rule:create", "firewall-rule:delete")

ADMIN = {
    ("ubuntu 26.04.1", "netplan"): _NETWORK + _TIMESYNCD + _CHRONY + _SYSLOG + _ACCOUNTS + _FIREWALL,
    ("ubuntu 24.04.5", "netplan"): _NETWORK + _TIMESYNCD + _CHRONY + _SYSLOG + _ACCOUNTS + _FIREWALL,
    ("ubuntu 22.04.5", "netplan"): _TIMESYNCD + _SYSLOG + _ACCOUNTS + _FIREWALL,
    ("debian 13.8", "netplan"): _NETWORK + _TIMESYNCD + _CHRONY + _SYSLOG + _ACCOUNTS + _FIREWALL,
    ("debian 13.7", "networkd"): _NETWORK + _TIMESYNCD + _SYSLOG + _ACCOUNTS + _FIREWALL,
    ("debian 13.7", "ifupdown"): _TIMESYNCD + _SYSLOG + _ACCOUNTS + _FIREWALL,
    ("debian 12.15", "networkd"): _NETWORK + _TIMESYNCD + _SYSLOG + _ACCOUNTS + _FIREWALL,
    ("fedora 45", "networkmanager"): _NETWORK + _CHRONY + _SYSLOG + _ACCOUNTS + _FIREWALL,
    ("fedora 44", "networkmanager"): _NETWORK + _CHRONY + _SYSLOG + _ACCOUNTS,
    ("raspberry-pi-os 13.7", "networkmanager"): _NETWORK + _TIMESYNCD + _SYSLOG + _ACCOUNTS + _FIREWALL,
    ("proxmox-ve 9.3.1", "ifupdown2"): _NETWORK + _CHRONY + _SYSLOG + _ACCOUNTS,
}
