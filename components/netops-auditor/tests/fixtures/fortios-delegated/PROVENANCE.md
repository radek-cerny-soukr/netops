# Restricted FortiOS access profile captures

FortiGate 60F, FortiOS 7.6.8 build 3744, captured 2026-12-01 over SSH with an
administrator whose access profile grants read access to the system configuration
(without administrators), network, firewall, VPN, security profile, wireless and
Fabric view groups, and no access to the Security Fabric, user and log groups.

`ltd-replies.txt` holds the device replies to every Auditor collection command
except `get system status` and `show`, separated by `### <command>` lines. Each
refused read is the device's literal reply. FortiOS 7.6.8 answers a path outside the
access profile with `command parse error before '<word>'` and
`Command fail. Return code -61`. The probe commands ending in `| grep -c config`
return a line count. The full readbacks of `system interface` keep only the `wan1`
and `wan2` entries. The trailing blank line before each prompt and the
terminal carriage returns were removed.

`ltd-status.txt` is the `Version` line of `get system status` from the same FortiGate
(captured 2026-12-01). The other lines, which identify the unit, were removed. On the same
day a `super_admin` session on that FortiGate read every path in `ltd-replies.txt` with
`show [full-configuration] <path> | grep -c config` and got a positive count for each. The
same session got `command parse error before 'ssl'` and `Command fail. Return code -61`
for `show vpn ssl settings`, a path the model lacks.

`ltd-show.conf` is a reduction of the same account's `show` output. It keeps the
`system global`, `system interface` (`wan1` and `wan2`), `system snmp sysinfo`,
`system ntp`, `firewall policy` and `firewall address` tables in their device order.
The address table keeps the default objects without a domain name and three host
objects. Policy, interface and address names that identify the site were replaced
with neutral names. UUIDs and comments were removed. The interface table omits the
policy destination interfaces, so the rules that resolve them report `dstintf-unresolved`.

Both files went through `components/netops-helper/tests/support/anonymize_fixture.py`
(documentation addresses), and the FortiToken Cloud region host was replaced with
`fic.example.com`. The hostname is the factory default model name.

## Live delegated MCP verification

On 2026-12-02 an authorized delegation profile collected from a physical
FortiGate 60F running FortiOS 7.6.8 build 3744. One pinned SSH session ran all
41 configured read commands and the MCP response named the committed profile run.
Its coverage reported three visibility gaps. A second profile with an incorrect
password received `delegated-collection-failed` and its store still had zero runs.
