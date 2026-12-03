These are scoped CLI replies from a FortiGate 60F running FortiOS 7.6.8
build 3744 and both members of a FortiGate 80F pair running FortiOS 8.0.2
build 0251. Device serials, addresses and the HA group name were replaced
with example values. Status and FortiAP replies retain the fields used by
Admin. Tests model the changes observed after commands and label modeled
sessions or firmware-change outcomes in the test code.

The secondary restart tests model the filtered `diagnose sys ha dump-by group`
rows using the [Fortinet HA uptime example](https://community.fortinet.com/fortigate-3/technical-tip-how-to-verify-ha-cluster-members-individual-uptime-96824).
The nonzero ages 51203 and 3 were observed together on both members of the
FortiOS 8.0.2 pair. The other relative ages, member priorities and post-restart
role changes are synthetic.
