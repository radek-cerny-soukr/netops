# Junos authentication and maintenance fixtures

Captured from virtual Junos 26.2R1.7 and processed with the Helper fixture anonymizer. The routing-engine and schedule outputs were captured on 2026-12-02. The uptime and version outputs reuse the earlier virtual measurement in the adjacent Junos fixture directory, with the vendor XML namespace preserved for the parser.

| Fixture | Command |
| --- | --- |
| version.txt | show version \| no-more |
| uptime.json | show system uptime \| display json \| no-more |
| routing-engine.json | show chassis routing-engine \| display json \| no-more |
| reboot-schedule.txt | show system reboot \| no-more |
| radius-target.set | show configuration system radius-server ADDRESS \| display set \| no-more |
| tacplus-target.set | show configuration system tacplus-server ADDRESS \| display set \| no-more |
| authentication-order.set | show configuration system authentication-order \| display set \| no-more |
| system-users.txt | show system users \| no-more |

The AAA capture removes the device secret before anonymization. The replay changes boot timestamps and the version line to represent an observed restart or upgrade. It uses synthetic vault and device values and simulates device commits. The CLI syntax for reboot and the AAA order also appears in the [Juniper reboot reference](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/request-system-reboot.html) and the [Juniper authentication-order reference](https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/junos-os-authentication-order.html).

The second review derives an unavailable or different boot from the uptime capture, duplicates its routing engine row, and changes the captured zero-session summary to one session without a header. AAA authorization variants use the adjacent measured super-user capture and a synthetic read-only class or permission change. The fake PTY uses an echoed synthetic vault value and a simulated Junos compare and error with a synthetic encrypted value.
