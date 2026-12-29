# Auditor for Linux hosts

Use catalog key `linux` and inventory platform `linux`. The Auditor reads a Linux host through pinned SSH with fixed read-only commands, or audits an imported snapshot file in the same format (`run --platform linux`). The rules cover the SSH daemon, local accounts and sudo, time, logging, the packet filter, SNMP, listening services, kernel network parameters and package updates (Debian family and Fedora).

## What is verified

A development build was **verified by live reading** on 2026-12-03. `collect` read each host over SSH with a pinned host key, once without and once with an audit intent, and every rule was compared with an independent manual reading of the same host. All 28 rule outcomes in that build matched the manual readings, including the reasons for any `not-evaluated` results. The live captures predate the per-interface `rp_filter` read. Subsequent rule changes were checked offline.

| System | Account used | Rules not evaluated and why |
|---|---|---|
| Debian 13.7 (cloud image, sudo 1.9.16) | dedicated account with exactly the sudoers entry below | `l3.firewall-none`, `l3.input-accept-any`, `mgmt.ssh-listen-scope`: nftables not installed (`command-unavailable: nft`); `services.security-updates`: package lists older than 7 days |
| Ubuntu 26.04.1 LTS (sudo-rs 0.2.13) | dedicated account with exactly the sudoers entry below | `aaa.sudo-nopasswd-all`: sudo-rs ships no `cvtsudoers` (`command-unavailable: sudoers`); `services.security-updates`: package lists older than 7 days |
| Ubuntu 24.04.5 LTS | existing administrator with unrestricted sudo | `logging.no-remote`: syslog-ng; `mgmt.ssh-listen-scope`: nftables prerouting chains of the container and VM networks |
| Proxmox VE on Debian 13.8 (kernel 7.0-pve; the Proxmox VE identity test fixture is an older Debian 13.7 capture) | existing administrator with UID 0 | `logging.no-remote`: syslog-ng; `mgmt.ssh-listen-scope`: the Proxmox VE firewall uses legacy iptables |

- The sudoers entry below was installed on the Debian and the Ubuntu 26.04 host: `visudo -c` accepts it with sudo and sudo-rs, the listed commands run without a password and other commands are refused. On the other two hosts the existing accounts had more rights than the entry, so they say nothing about it.
- The live findings covered 17 rules. `aaa.empty-password`, `aaa.sudo-unsafe-dropin`, `time.no-ntp-source`, `time.not-synchronized`, `logging.journald-volatile`, `l3.input-accept-any`, `l3.rp-filter`, `snmp.v1v2c-community`, `snmp.rw-access`, `services.cleartext` and `services.reboot-required` were read live only in their clean state; their findings are verified on **synthetic** fixtures written from the documented output formats. No host ran an SNMP agent, so SNMP masking was verified only with fixtures; no host had a password hash in `getent` output, and no hash appeared in any stored snapshot, report, log or MCP answer.
- The real answers of the Debian 13.7 and Ubuntu 26.04.1 hosts and a Proxmox VE firewall excerpt are kept as anonymized test fixtures; the tests replay them and the synthetic fixtures through the real SSH collector with a fake transport, the parser, the rules, the store and the MCP read tools, and run the import recipe below against stub commands.
- Rule changes made after the live reading were checked against the real output of the tools in throwaway Debian 13 (sudo 1.9.16p2, rsyslog 8.2504, procps 4.0.4, OpenSSH 10.0) and Ubuntu 26.04.1 (sudo-rs 0.2.13, rsyslog 8.2512, OpenSSH 10.2) containers: the sudoers entry below with `""` (the listed commands run, `iptables-legacy-save` with any argument is refused, `visudo -c` parses it), the earlier filtered rsyslog read over `/etc/rsyslog.conf` and `/etc/rsyslog.d` with a disabled drop-in (`rsyslogd -N1` loads no action from it), `sysctl -a -r` for the per-interface `rp_filter` values, `sshd -T` with `AuthenticationMethods` and `apt-config dump` with `APT::Periodic::Enable "0"`. The live captures above predate the `rp-filter` source; replayed, `l3.rp-filter` on the Debian capture (`all` = 0) stays `not-evaluated` for the missing source. Both archived snapshots list services only. Replaying either leaves `services.no-auto-updates` unevaluated because the snapshot contains no timer rows.
- The three package rules on Fedora and the `sudoers` source on Ubuntu 26.04 were verified live on 2026-12-23 with the dedicated account: Fedora 45 and Fedora 44 (dnf5) before and after package updates and with `dnf5-plugin-automatic` installed, and Ubuntu 26.04.1 with `cvtsudoers.ws` and the extra sudoers line below. The other rules were not compared with a manual reading on Fedora.
- Other distributions (RHEL and derivatives, Alpine, OpenWrt, VyOS) and other releases are not tested. On a distribution outside the Debian family other than Fedora the package rules stay `not-evaluated`.

Linux as the *NetOps host* (Docker, installation checks) and Linux as an *audited device* are separate: a qualified NetOps host says nothing about an audited Linux device.

## Account

Use a dedicated unprivileged account with an SSH key. Commands that need root run through `sudo -n` by their full path and need a fixed sudoers entry without wildcards (a wildcard argument would let the account read other paths). A command listed without arguments allows any arguments in sudoers, so `iptables-legacy-save ""` allows only the call without arguments; without `""` the account could write files as root with `iptables-legacy-save --file`. The paths are those of Debian 13, Ubuntu 24.04 and 26.04 and Proxmox VE; a program that is not installed is reported as `command-unavailable`, not as a refusal. The `sudoers` source looks for `cvtsudoers` and then for `cvtsudoers.ws` and runs the program it finds by its absolute path, so the entry must name that path (`command -v cvtsudoers cvtsudoers.ws` as the audit account prints it). The package rules on Fedora need no sudo.

```text
Cmnd_Alias NETOPS_AUDIT = /usr/sbin/sshd -T, /usr/bin/passwd -S -a, /usr/bin/cvtsudoers -f sudoers /etc/sudoers, \
    /usr/bin/find /etc/sudoers /etc/sudoers.d -maxdepth 1 -ls, /usr/sbin/nft list ruleset, \
    /usr/sbin/iptables-legacy-save "", /usr/sbin/pve-firewall status, /usr/bin/cat /etc/snmp/snmpd.conf, \
    /usr/bin/ss -lntupH
netops-audit ALL = (root) NOPASSWD: NETOPS_AUDIT
```

Ubuntu 26.04 uses sudo-rs and ships the program only as `cvtsudoers.ws`. Add this line there; without it `aaa.sudo-nopasswd-all` stays `not-evaluated` with `access-denied: sudoers`:

```text
netops-audit ALL = (root) NOPASSWD: /usr/bin/cvtsudoers.ws -f sudoers /etc/sudoers
```

If you restrict the account to exact SSH commands, allow the updated `chrony` and `rsyslog` commands from the [table of sources](#sources). Prefix each with `env LC_ALL=C`. Without the new `rsyslog` command, `logging.no-remote` stays `not-evaluated`. Without the `chrony` command, the time rules stay `not-evaluated` on hosts that use chrony. The sudoers entry does not change.

A refused read of `/etc/os-release` or `sshd -T` creates no audit. Any other refused, missing or failed read leaves only the rules that need it `not-evaluated`, with the cause: `access-denied: <source>`, `command-unavailable: <source>`, `file-missing: <source>` or `unproven: <source>`. The collection report names the distribution, version, family and kernel release read from the host.

## Sources

| Source | Command | Notes |
|---|---|---|
| `os-release` | `cat /etc/os-release` | identity and family (`ID`, `ID_LIKE`); required |
| `kernel` | `uname -r` | a release ending in `-pve` marks Proxmox VE |
| `sshd` | `sudo -n /usr/sbin/sshd -T` | effective global SSH configuration; required |
| `passwd`, `group` | `getent passwd`, `getent group` | a password field other than empty, `x`, `*`, `!`, `!!` or `!*` is masked (also a locked hash `!$6$…`) |
| `passwd-status` | `sudo -n /usr/bin/passwd -S -a` | password state only; `/etc/shadow` is never read |
| `sudoers` | `cvtsudoers` or `cvtsudoers.ws` through `sudo -n` with `-f sudoers /etc/sudoers`, whole command below | the policy flattened with its includes |
| `sudoers-files` | `sudo -n /usr/bin/find /etc/sudoers /etc/sudoers.d -maxdepth 1 -ls` | owner and mode |
| `timedatectl`, `timesync` | `timedatectl show`, `timedatectl show-timesync --all` | |
| `chrony` | `sh -c 'out=$(chronyc -n sources </dev/null 2>/dev/null); rc=$?; printf "%s\n" "$out"; exit $rc'` | read through a pipe of the shell, without the input and standard error of the session: SELinux on Fedora does not let `chronyc` use the pipes of an SSH session and logs each one as a denial |
| `rsyslog` | `grep -rsHZ -e '' /etc/rsyslog.conf /etc/rsyslog.d` | each file name followed by NUL and one physical line, blank lines included. The collector replaces full-line comments with markers before hashing, logging or storage. Passwords, tokens, database credentials and URL userinfo in other lines are masked |
| `journald`, `journal-dir` | `systemd-analyze cat-config systemd/journald.conf`, `stat -c %F /var/log/journal` | |
| `nft`, `iptables-legacy`, `pve-firewall` | `sudo -n /usr/sbin/nft list ruleset`, `sudo -n /usr/sbin/iptables-legacy-save`, `sudo -n /usr/sbin/pve-firewall status` | |
| `snmpd` | `sudo -n /usr/bin/cat /etc/snmp/snmpd.conf` | communities (also a quoted value with spaces), passphrases, keys and the values of any directive whose name contains `pass`, `secret` or `key` are masked, also the `-c`, `-A`, `-X` and `-3m`/`-3M`/`-3k`/`-3K` values of `trapsess` and `proxy` |
| `listeners` | `sudo -n /usr/bin/ss -lntupH` | |
| `unit-files`, `running` | `systemctl list-unit-files --type=service,timer --no-legend --no-pager`, `systemctl list-units --type=service --state=running --no-legend --no-pager --plain` | which services and timers exist and which services run |
| `sysctl` | `/usr/sbin/sysctl -e net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route net.ipv6.conf.all.accept_source_route net.ipv6.conf.default.accept_source_route net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter` | a missing IPv6 key means IPv6 is disabled |
| `rp-filter` | `/usr/sbin/sysctl -a -r '[./]rp_filter$'` | always collected for every interface; the rule uses it when `all` is 0 |
| `apt-upgradable`, `apt-lists`, `apt-config` | `apt list --upgradable`, `stat -c %Y /var/lib/apt/lists`, `apt-config dump` | the package lists are never refreshed (no `apt update`); only `APT::Periodic::` and `Acquire::http`, `Acquire::https` or `Acquire::ftp` `::Proxy` lines of `apt-config` are kept. A proxy keeps its address, with the URL userinfo masked through the last `@` before the path, also when a password contains `?`, `#` or `@`. The reference recipe below keeps the same lines and masks the userinfo the same way |
| `reboot-required`, `clock` | `stat -c %n /var/run/reboot-required`, `date -u +%s` | |
| `dnf-security`, `dnf-lists`, `dnf-automatic`, `dnf-reboot` | whole commands below | read only when `/etc/os-release` says `ID=fedora` |

The `sudoers` source is one shell command:

`sh -c 'p=$(command -v cvtsudoers || command -v cvtsudoers.ws) || { echo "cvtsudoers: command not found" >&2; exit 1; }; exec sudo -n "$p" -f sudoers /etc/sudoers'`

The collector accepts exit statuses 0 and 1 from `grep`. The full answer travels over SSH. The rsyslog read requires `grep -Z`, supported by GNU grep on Debian, Ubuntu, Fedora and Raspberry Pi OS. BusyBox grep in the Alpine test image rejects this option (exit 2). The collector has no fallback to ambiguous delimiters.

The snapshot still uses `file:line`. For paths containing a colon, CR or LF, the collector adds a second leading slash and percent-encodes the path. For example, `/etc/rsyslog.d/a:b.conf` becomes `//etc/rsyslog.d/a%3Ab.conf`. Only these marked paths are decoded before matching and sorting includes. Literal percent signs in ordinary names retain their meaning. Even when the read fails, the collector discards the text of full-line rsyslog comments before recording the response size or digest.

On Fedora the collector reads `clock` after `dnf-security` and `dnf-lists` so a metadata refresh during the read can be dated against the later clock. The stored block order stays the same. The Fedora sources run as the audit account without sudo. The dnf commands use a temporary home, cache and state directory that is removed at the end, and `--cacheonly`: nothing is downloaded and no cache or log stays on the host. dnf copies the metadata of the system into that directory for the time of the command (about 100 MB in `/tmp`).

- `dnf-security`, the available security updates from the metadata that dnf last stored for the whole system: `sh -c 'd=$(mktemp -d) || exit 1; trap "rm -rf \"$d\"" EXIT; export HOME="$d" XDG_CACHE_HOME="$d/cache" XDG_STATE_HOME="$d/state"; dnf -q --cacheonly updateinfo list --security --json'`
- `dnf-lists`, the age of the metadata of the `updates` repository: `stat -c %Y /var/cache/libdnf5/updates-????????????????/repodata/repomd.xml`
- `dnf-automatic`, only the `apply_updates` lines of the `[commands]` sections in the order in which dnf5 applies the files, and the number of files read; the files can hold mail credentials, which are never printed: `sh -c 'n=0; for d in /usr/share/dnf5/dnf5-plugins/automatic.conf.d /etc/dnf/automatic.conf.d; do [ ! -d "$d" ] || { [ -r "$d" ] && [ -x "$d" ]; } || exit 1; done; for f in /usr/share/dnf5/dnf5-plugins/automatic.conf /usr/share/dnf5/dnf5-plugins/automatic.conf.d/*.conf /etc/dnf/dnf5-plugins/automatic.conf /etc/dnf/automatic.conf /etc/dnf/automatic.conf.d/*.conf; do [ -e "$f" ] || [ -L "$f" ] || continue; [ -f "$f" ] && [ -r "$f" ] || exit 1; awk "/^[ \t]*\[/ {s=\$0} s ~ /^[ \t]*\[commands\]/ && /^[ \t]*apply_updates[ \t]*=/" "$f" || exit 1; n=$((n+1)); done; echo "read=$n"'`
- `dnf-reboot`, without repositories, because dnf would otherwise need file lists that `dnf makecache` does not store: `sh -c 'd=$(mktemp -d) || exit 1; trap "rm -rf \"$d\"" EXIT; export HOME="$d" XDG_CACHE_HOME="$d/cache" XDG_STATE_HOME="$d/state"; dnf --cacheonly --disablerepo="*" needs-restarting -r; printf "\nrc=%s\n" "$?"'`

Every command runs in the C locale (`env LC_ALL=C` before the command; sudo keeps `LC_ALL`), because Debian and Ubuntu load the system locale into an SSH session and a host installed in another language would otherwise translate the output of `apt`, `stat` and `sudo`. Standard error is never stored; the snapshot keeps only its class (`none`, `command-missing`, `file-missing`, `denied`, `other`) and the exit status. Live SSH collection masks recognized secrets with `NETOPS_REDACTED` before hashing or storing the snapshot. Findings carry only counts, states, account names, ports and paths.

## Rules

| Rule | Finding | Not evaluated when |
|---|---|---|
| `mgmt.ssh-root-login` | `PermitRootLogin yes`, or key-only root login outside Proxmox VE without `ssh_root_key_login_allowed` | unknown value |
| `mgmt.ssh-password-auth` | password or PAM keyboard-interactive authentication that `AuthenticationMethods` allows alone or as the first method (`any` allows it), unless `ssh_password_auth_allowed`; a password after another method (`publickey,password`) is not a finding | key missing |
| `mgmt.ssh-weak-crypto` | CBC ciphers, MD5/RIPEMD-160/truncated SHA-1/64-bit UMAC MACs, SHA-1 Diffie-Hellman | list missing |
| `mgmt.ssh-client-alive` | `ClientAliveInterval` × `ClientAliveCountMax` is 0 or above 600 s: an unresponsive client is not dropped within ten minutes. This is not an idle-session limit; a client that answers stays connected while its user is idle, and `ChannelTimeout` or shell `TMOUT` are not read | value missing |
| `mgmt.ssh-max-auth-tries` | `MaxAuthTries` above 4 | value missing |
| `mgmt.ssh-listen-scope` | with `management_prefixes`: sshd listens on a wildcard address and the nftables input hook accepts the SSH port from outside the prefixes | legacy iptables or Proxmox VE firewall in use, ingress/prerouting chains, jumps, unsupported match expressions or a drop that covers only part of the sources |
| `aaa.uid0` | an account other than `root` with UID 0 | |
| `aaa.empty-password` | `passwd -S` state `NP` or an empty password field | |
| `aaa.baseline-drift` | with `account_baseline`: a login shell or `sudo`/`wheel`/`admin` membership outside the baseline | |
| `aaa.sudo-nopasswd-all` | `NOPASSWD` (or `!authenticate`) for `ALL` or an alias that expands to `ALL`, except `sudo_nopasswd_accounts` | include lines left in the policy |
| `aaa.sudo-unsafe-dropin` | `/etc/sudoers` or an included drop-in not owned by root or writable by group/others | unknown listing |
| `time.no-ntp-source` | no running time service or no configured source, including a local chrony reference clock | incomplete chrony table, missing timesyncd server lists, or a different NTP daemon (ntpd, ntpsec or OpenNTPD) |
| `time.not-synchronized` | `NTPSynchronized=no` | missing or unknown `NTPSynchronized` |
| `time.unexpected-server` | with `ntp_servers`, a network source outside the list | incomplete source data, names in the chrony policy, or a comparison requiring DNS with no proven violation |
| `logging.no-remote` | rsyslog has no loaded forwarding action, or none of rsyslog, syslog-ng and systemd-journal-upload runs | syslog-ng configuration, ambiguous file names, syntax or include paths without independent forwarding evidence |
| `logging.journald-volatile` | `Storage=volatile`/`none`, or `auto` without `/var/log/journal` | |
| `l3.firewall-none` | no drop policy, drop or reject in an nftables input hook chain, and no DROP or REJECT reachable from `INPUT` in the legacy iptables filter table; a running Proxmox VE firewall service with the host firewall off filters nothing | one backend unreadable (for example `nft` not installed) while the other shows no filtering; filtering found in either backend is enough |
| `l3.input-accept-any` | filtering exists but no input chain denies by default | one backend unreadable while the other has no default deny; Proxmox VE firewall rules filter the host (their input policy is not read) |
| `snmp.v1v2c-community` | the running agent has a community directive (count only) | include directives |
| `snmp.rw-access` | `rwcommunity`, `rwuser` or a VACM write view | include directives |
| `services.unexpected-listener` | with `allowed_listeners`: a non-loopback socket outside the list | |
| `services.cleartext` | telnet, FTP, TFTP or r-services listen on a non-loopback address: a known daemon by its process name, or a well-known port (21, 23, 69, 512–514) held by no named process or by inetd, xinetd, systemd or BusyBox; another named process on such a port (for example `rsyslogd` receiving syslog on tcp/514) is not a finding | |
| `l3.ip-forward` | forwarding on without a `host_roles` role (`router`, `hypervisor`, `container-host`) | |
| `l3.redirects` | ICMP redirects accepted or sent, or source routing accepted (`all`/`default`) | |
| `l3.rp-filter` | an interface other than `lo` whose `rp_filter` and `all` are both 0 (the kernel uses the higher value); `default` only seeds interfaces created later | `all` is 0 and the per-interface values are unreadable |
| `services.security-updates` | pending updates from a `*-security` suite (Debian family) or distinct package versions with a security advisory (Fedora) | unsupported distribution, missing, stale or future metadata, or unrecognized output (`unproven: apt-upgradable format` or `unproven: dnf-security format`) |
| `services.no-auto-updates` | missing or masked unattended-upgrades service, disabled periodic upgrades, missing or disabled update timer (including either mask), or Fedora automatic updates off | unsupported distribution, inconclusive unit data, or unreadable Fedora configuration or unknown value |
| `services.reboot-required` | `/var/run/reboot-required` exists (Debian family), or `dnf needs-restarting -r` names an updated core package (Fedora); advisories that suggest a reboot for another package are not read | other distribution; another answer of `dnf needs-restarting` |

`sshd -T` prints the global configuration; `Match` blocks are not evaluated. Per-interface sysctl values other than `rp_filter`, `ip6tables-legacy` rules and SNMP include files are not read. Settings follow the Linux defaults as the tools print them, so a default Ubuntu installation reports for example the disabled client alive check, `MaxAuthTries 6` and accepted ICMP redirects.

### Time sources

A complete `chronyc -n sources` table needs the header, divider and every row. The optional older `210 Number of sources = N` line must match the row count. Samples can use fractional seconds or units up to years. A damaged row or header leaves both source rules unevaluated (`unproven: chronyc sources`). A local reference clock (`#`, such as GPS or PPS) counts even when unselected. Only servers (`^`) and peers (`=`) are compared with `ntp_servers`. Use addresses for chrony (`unproven: ntp_servers names on a chrony host`). Synchronization is checked independently.

For systemd-timesyncd the primary list combines system, link and runtime servers. The fallback list is used when the primary list is empty. The policy check also covers the selected server, including a selected fallback. The selected name and its reported address identify one server and either may match. An unmatched name could belong to an allowed address and vice versa, even in a mixed list. Without a known pairing, the result is `unproven: timesyncd name and address comparison` unless another violation is proven. Missing system or fallback properties give `unproven: timesyncd servers`.

### Remote logging

The check starts at `/etc/rsyslog.conf` and processes includes in load order. A `*.conf` pattern skips `50-remote.conf.disabled`. A directory matched by the pattern contributes its visible files and subdirectories. A legacy `$RuleSet` selection carries over into the next file. `$DefaultRuleset` replaces the default destination for incoming messages. It does not change where subsequent rules are defined.

The check follows literal `call` and `call_indirect` references, input bindings and module bindings. In rsyslog 8.2504, `impstats`, `imklog` and `immark` can send their own messages to a ruleset. For `imdtls`, `imkafka` and `imrelp`, the module supplies a default for its inputs. An explicit `config.enabled` enables an object only when its value is `on` (case sensitive).

An unconditional `stop` or discard (`~`) ends the script, including after `*.*` and in a continuation such as `& stop`. A stop in a synchronous call also ends the calling script. The check considers both branches of a condition and the body of a loop. It does not simulate message contents or prove that a particular message matches a selector.

A single reachable legacy forwarding action or `omfwd` or `omrelp` action establishes configured forwarding, even if another statement is unclear. Targets can be literal addresses, host names, arrays or backtick expressions using `echo` or `cat`. The auditor never executes expressions or checks delivery. Comments, template text and unrelated commands do not establish forwarding. A running systemd-journal-upload service also satisfies the rule.

Without forwarding evidence, a statement that could hide an action, an incomplete block or an unresolved ruleset call gives `unproven: rsyslog syntax`. A dynamic or ambiguous include path gives `unproven: rsyslog include path`, and an external include gives `unproven: rsyslog include outside /etc/rsyslog.d`. A remote action that cannot be assigned to a file gives `unproven: rsyslog file names`.

The check bounds repeated include expansion and wildcard scans in proportion to the captured input. Exceeding this bound gives `unproven: rsyslog include expansion`.

A full-line `#` comment ending in a backslash also disables the next line, even with spaces after the backslash. Each further trailing backslash extends the comment by one line. A blank line or the end of the file ends the continuation. The snapshot keeps the file name, `#` and any continuation backslash for each commented line. It keeps blank lines with their file names. The text of these comments can be in any encoding. Bytes outside UTF-8 in any other line, including the text of a `/* ... */` block and a comment after a statement, still end the collection with `invalid-utf8`.

Inside a `/* ... */` block `#` has no meaning to rsyslog and the first `*/` ends the block, also on a line starting with `#` or on its continuation. A commented line that contains `*/` therefore keeps it (`#*/`). If text follows on the same or the continued line, `NETOPS_REDACTED` replaces it. rsyslog runs that text when a block was open, so the audit stops reading the file there. Without other forwarding evidence it gives `unproven: rsyslog syntax`. Outside a block the whole line is a comment.

A backslash may split a parameter or its value across lines. If the joined line ends inside an open object or expression, rsyslog can reject the configuration. This also applies before `then` in an unparenthesized `if`, before `do` in a `foreach` and before the semicolon of `set`, `unset` or `call_indirect`. A joined line can end just after the delimiter. Newlines within a quoted string or a block comment belong to that string or comment. Ordinary multiline objects without a backslash are unaffected.

Inside a multiline string a physical line beginning with `#` is data. The marker can conceal a closing quote followed by a `stop` or another action. In this case and for rejected continuations the audit stops following the script, including the rest of any file that included it. Without prior forwarding evidence the result is `not-evaluated` (`unproven: rsyslog syntax`).

Older snapshots collected with `grep -rsHv` omit full-line comments and blank lines. A disabled forwarding action after a continued comment can therefore appear active in those snapshots. The result is now `not-evaluated` if an older snapshot contains `foreach` without parentheses or a continued line that ends inside an open object or expression after joining, unless earlier evidence already establishes forwarding. Collect a new snapshot or check the original file and verify receipt at the destination.

### Package evidence

APT needs a single list timestamp. DNF uses the newest timestamp for the system updates repository. Ages from 0 through 604800 seconds are valid. Missing, invalid or future times give `unproven: package list age`. Older data gives `unproven: package lists older than 7 days`. Every DNF advisory must have nonblank `name`, `type`, `severity` and `nevra` strings with type exactly `security`. A single malformed row invalidates the response. The count uses distinct original NEVRA values.

Debian-family systems need an unmasked `unattended-upgrades.service`, an enabled `APT::Periodic::Unattended-Upgrade` and an enabled `apt-daily-upgrade.timer`. Setting `APT::Periodic::Enable` to `0` stops all periodic APT tasks. A missing or conflicting service state gives `unproven: unattended-upgrades.service`. Fedora needs `dnf5-automatic.timer` or `dnf-automatic.timer` and an enabled `apply_updates` setting.

When checking a timer, a listing with other timers but no matching unit means `not-installed`. A listing without timers, an alias alone, a missing or unknown state, or conflicting states give `unproven: unit-files timers`. An alias with a real unit uses that unit's state. Both `masked` and `masked-runtime` disable a unit.

## Distribution families

The family comes from `ID` and `ID_LIKE` in `/etc/os-release`: `debian` (Ubuntu, Debian, Proxmox VE) or `rhel` (Fedora, RHEL and derivatives). SSH, account, sudo, time, logging, packet filter, SNMP, listener and sysctl rules are evaluated on every family. The package rules use the Debian tools, or dnf5 when `ID` is exactly `fedora`, and return `not-evaluated` with `unproven: distribution family` on any other distribution, including RHEL and CentOS, instead of a finding.

## Audit intent

The Linux intent fields are accepted only with `--platform linux`; `management_prefixes` is shared with the other catalogs.

```json
{
  "audit_intent": {
    "management_prefixes": ["192.0.2.0/24", "2001:db8::/32"],
    "ssh_root_key_login_allowed": false,
    "ssh_password_auth_allowed": false,
    "account_baseline": {"login_accounts": ["root", "operator1"], "sudo_accounts": ["operator1"]},
    "sudo_nopasswd_accounts": ["netops-admin"],
    "ntp_servers": ["192.0.2.123"],
    "allowed_listeners": ["tcp/22", "udp/123:chronyd"],
    "host_roles": ["hypervisor"]
  }
}
```

A listener entry is `tcp/<port>` or `udp/<port>`, optionally with `:<process>`.

## Collection, import and MCP

`auditor collect` reads a device whose inventory platform is `linux` over SSH with a pinned host key. `required_sections` names sources from the table above.

A collection error that quotes a device field value masks `ENC` values, assignments such as `password=` or `token:` and URL userinfo, and keeps the rest of the value. In a field value the URL authority ends at the first `/`, `?` or `#` (RFC 3986), so `https://api.example.test?to=ops@example.org` stays readable and `https://T0KEN@api.example.test?to=ops@example.org` shows `https://NETOPS_REDACTED@api.example.test?to=ops@example.org`. A password with a raw `?` or `#` is masked through the last `@` when the text before it holds `:` and a value that is not a port. A value longer than 120 characters is cut after secret masking and shown as its first 120 characters followed by `… (N bytes)` with the size of the whole value, so an oversized device answer cannot flood the error.

To collect a new audit through MCP, configure Auditor with `catalog: "linux"` and enroll the Linux device in a delegated profile. Supply the public `host_key`, its matching `host_key_fingerprint` and a dedicated audit account with the access described above. A token with `collect: true` can call `audit_collect` with the enrolled device alias. The collector runs the same fixed reads as the CLI, redacts the snapshot before recording the run in the profile store and returns its run ID, `evaluation_complete` and coverage. [Configure delegation](tools.md#delegated-ssh-collection)

If a saved snapshot lists only services under `unit-files`, collect a new snapshot with NetOps 1.0.17 or later to check the update timer.

Offline `auditor import-snapshot --platform linux` masks the sources with the same rules as `auditor collect` before it stores the snapshot, in the form that `collect` stores for the same sources. A snapshot that starts with `# netops-linux-snapshot 1` is imported this way also without `--platform`, and an invalid one is refused. `auditor run --platform linux` fingerprints the stored, masked bytes. The reference recipe below has limited masking of its own, and the import applies the collector rules to its output. Keep that output private until it is imported. The recipe uses Python 3 to replace rsyslog comment text before printing the snapshot. Discard partial output if the recipe exits with an error.

<!-- linux-snapshot-recipe -->
```sh
#!/bin/sh
# Writes a NetOps Linux snapshot to standard output; run it as the audit account.
set -u
# The rules read the English output of apt, stat and sudo.
LC_ALL=C
export LC_ALL
err=$(mktemp) || exit 1
trap 'rm -f "$err"' EXIT
printf '%s\n' '# netops-linux-snapshot 1'
# Keep the NUL delimiters out of shell variables. Prefix the masked answer with the grep status.
read_rsyslog() {
  python3 -c '
import subprocess
import sys
from urllib.parse import quote_from_bytes

result = subprocess.run(["sh", "-c", sys.argv[1]], stdout=subprocess.PIPE)
sys.stdout.buffer.write(b"%d " % result.returncode)
records = iter(result.stdout.split(b"\0"))
path = next(records)
continued = {}
for record in records:
    raw, _, following = record.partition(b"\n")
    body = raw.strip()
    ended, star = continued.pop(path, (None, b""))
    if body and (ended is not None or body.startswith(b"#")):
        more = body.endswith(b"\\")
        body = star + (body[:-1] if more else body)
        marker = b"#"
        if ended == 1:
            marker = b"NETOPS_REDACTED" if body else b""
            ended = 2 if body else 1
        elif not ended:
            _, end, rest = body.partition(b"*/")
            ended = 0 if not end else 2 if rest.strip() else 1
            marker += end + (b" NETOPS_REDACTED" if rest.strip() else b"")
        if more:
            continued[path] = ended, b"*" if body.endswith(b"*") else b""
            marker += b"\\"
        raw = marker
    try:
        path.decode("utf-8")
        raw.decode("utf-8")
    except UnicodeDecodeError:
        sys.exit("invalid-utf8")
    if any(c in path for c in b":\r\n"):
        path = b"/" + quote_from_bytes(path).encode("ascii")
    sys.stdout.buffer.write(path + b":" + (raw[:-1] if raw.endswith(b"\r") else raw) + b"\n")
    path = following
if path:
    sys.exit("invalid grep output")
' "$1"
}
fedora=no
while IFS='|' read -r name command; do
  case $name in dnf-*) [ "$fedora" = yes ] || continue ;; esac
  if [ "$name" = rsyslog ]; then
    out=$(read_rsyslog "$command" </dev/null 2>"$err") || {
      cat "$err" >&2
      exit 1
    }
    rc=${out%% *}
    out=${out#* }
  else
    out=$(sh -c "$command" </dev/null 2>"$err")
    rc=$?
  fi
  if [ "$rc" -eq 0 ]; then class=none
  elif [ "$rc" -eq 127 ] || grep -qi 'command not found' "$err"; then class=command-missing
  elif grep -qiE 'a password is required|is not allowed to execute|not in the sudoers|may not run sudo|permission denied|operation not permitted|access denied|i.m afraid i can.t do that' "$err"; then class=denied
  elif grep -qi 'no such file or directory' "$err"; then class=file-missing
  else class=other
  fi
  case $name in
    passwd|group) out=$(printf '%s\n' "$out" | awk -F: 'BEGIN { OFS = ":" } NF >= 3 && $2 != "" && $2 != "x" && $2 != "*" && $2 != "!" && $2 != "!!" && $2 != "!*" { $2 = "NETOPS_REDACTED" } { print }') ;;
    snmpd) out=$(printf '%s\n' "$out" | sed -E \
      -e 's/^([[:space:]]*(rocommunity6?|rwcommunity6?|trapcommunity)[[:space:]]+)("[^"]*"|'\''[^'\'']*'\''|[^[:space:]]+)/\1NETOPS_REDACTED/I' \
      -e 's/^([[:space:]]*com2sec(6|unix)?[[:space:]]+(-Cn[[:space:]]+[^[:space:]]+[[:space:]]+)?[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+)("[^"]*"|'\''[^'\'']*'\''|[^[:space:]]+)/\1NETOPS_REDACTED/I' \
      -e 's/^([[:space:]]*(trapsink|trap2sink|informsink)[[:space:]]+[^[:space:]]+[[:space:]]+)("[^"]*"|'\''[^'\'']*'\''|[^[:space:]]+)/\1NETOPS_REDACTED/I' \
      -e 's/^([[:space:]]*(createuser|usmuser)[[:space:]]+(-e[[:space:]]+[^[:space:]]+[[:space:]]+)?[^[:space:]]+).*/\1 NETOPS_REDACTED/I' \
      -e 's/^([[:space:]]*[^[:space:]#]*(pass|secret|key)[^[:space:]]*)[[:space:]].*/\1 NETOPS_REDACTED/I' \
      -e '/^[[:space:]]*([Tt][Rr][Aa][Pp][Ss][Ee][Ss][Ss]|[Pp][Rr][Oo][Xx][Yy])[[:space:]]/s/([[:space:]]-(c|A|X|3[mMkK]))[[:space:]]*("[^"]*"|'\''[^'\'']*'\''|[^[:space:]]+)/\1 NETOPS_REDACTED/g') ;;
    rsyslog)
      out=$(printf '%s\n' "$out" | sed -E \
      -e 's#([A-Za-z][A-Za-z0-9+.-]*://)[^/[:space:]"'\'']+@#\1NETOPS_REDACTED@#g' \
      -e 's/((pwd|pass|password|passphrase|secret|token|apikey|api_key|key)[[:space:]]*=[[:space:]]*)"[^"]*"/\1"NETOPS_REDACTED"/Ig' \
      -e 's/(:om(my|pg)sql:[^,[:space:]]*,[^,[:space:]]*,[^,[:space:]]*,)[^;[:space:]]*/\1NETOPS_REDACTED/Ig') ;;
    apt-config) out=$(printf '%s\n' "$out" | awk 'index($0, "APT::Periodic::") == 1 || tolower($0) ~ /^acquire::(http|https|ftp)::proxy(::.*)?[ \t]+"/' \
      | sed -E 's#([A-Za-z][A-Za-z0-9+.-]*://)[^/[:space:]"'\'']+@#\1NETOPS_REDACTED@#g') ;;
  esac
  if [ "$name" = os-release ] && printf '%s\n' "$out" | grep -qE '^ID="?fedora"?$'; then fedora=yes; fi
  printf '### netops-linux %s rc=%s stderr=%s\n' "$name" "$rc" "$class"
  if [ -n "$out" ]; then printf '%s\n' "$out"; fi
done <<'SOURCES'
os-release|cat /etc/os-release
kernel|uname -r
sshd|sudo -n /usr/sbin/sshd -T
passwd|getent passwd
group|getent group
passwd-status|sudo -n /usr/bin/passwd -S -a
sudoers|sh -c 'p=$(command -v cvtsudoers || command -v cvtsudoers.ws) || { echo "cvtsudoers: command not found" >&2; exit 1; }; exec sudo -n "$p" -f sudoers /etc/sudoers'
sudoers-files|sudo -n /usr/bin/find /etc/sudoers /etc/sudoers.d -maxdepth 1 -ls
timedatectl|timedatectl show
timesync|timedatectl show-timesync --all
chrony|sh -c 'out=$(chronyc -n sources </dev/null 2>/dev/null); rc=$?; printf "%s\n" "$out"; exit $rc'
rsyslog|grep -rsHZ -e '' /etc/rsyslog.conf /etc/rsyslog.d
journald|systemd-analyze cat-config systemd/journald.conf
journal-dir|stat -c %F /var/log/journal
nft|sudo -n /usr/sbin/nft list ruleset
iptables-legacy|sudo -n /usr/sbin/iptables-legacy-save
pve-firewall|sudo -n /usr/sbin/pve-firewall status
snmpd|sudo -n /usr/bin/cat /etc/snmp/snmpd.conf
listeners|sudo -n /usr/bin/ss -lntupH
unit-files|systemctl list-unit-files --type=service,timer --no-legend --no-pager
running|systemctl list-units --type=service --state=running --no-legend --no-pager --plain
sysctl|/usr/sbin/sysctl -e net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route net.ipv6.conf.all.accept_source_route net.ipv6.conf.default.accept_source_route net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter
rp-filter|/usr/sbin/sysctl -a -r '[./]rp_filter$'
apt-upgradable|apt list --upgradable
apt-lists|stat -c %Y /var/lib/apt/lists
apt-config|apt-config dump
reboot-required|stat -c %n /var/run/reboot-required
dnf-security|sh -c 'd=$(mktemp -d) || exit 1; trap "rm -rf \"$d\"" EXIT; export HOME="$d" XDG_CACHE_HOME="$d/cache" XDG_STATE_HOME="$d/state"; dnf -q --cacheonly updateinfo list --security --json'
dnf-lists|stat -c %Y /var/cache/libdnf5/updates-????????????????/repodata/repomd.xml
clock|date -u +%s
dnf-automatic|sh -c 'n=0; for d in /usr/share/dnf5/dnf5-plugins/automatic.conf.d /etc/dnf/automatic.conf.d; do [ ! -d "$d" ] || { [ -r "$d" ] && [ -x "$d" ]; } || exit 1; done; for f in /usr/share/dnf5/dnf5-plugins/automatic.conf /usr/share/dnf5/dnf5-plugins/automatic.conf.d/*.conf /etc/dnf/dnf5-plugins/automatic.conf /etc/dnf/automatic.conf /etc/dnf/automatic.conf.d/*.conf; do [ -e "$f" ] || [ -L "$f" ] || continue; [ -f "$f" ] && [ -r "$f" ] || exit 1; awk "/^[ \t]*\[/ {s=\$0} s ~ /^[ \t]*\[commands\]/ && /^[ \t]*apply_updates[ \t]*=/" "$f" || exit 1; n=$((n+1)); done; echo "read=$n"'
dnf-reboot|sh -c 'd=$(mktemp -d) || exit 1; trap "rm -rf \"$d\"" EXIT; export HOME="$d" XDG_CACHE_HOME="$d/cache" XDG_STATE_HOME="$d/state"; dnf --cacheonly --disablerepo="*" needs-restarting -r; printf "\nrc=%s\n" "$?"'
SOURCES
```

## CIS mapping

The rules map to sections of the CIS Ubuntu Linux 24.04 LTS Benchmark; see [the Linux table in the CIS mapping](cis-mapping.md#cis-ubuntu-linux-2404-lts-mapping). Debian 13 and Proxmox VE use the same mapping as a derived reference.

## References

- [OpenSSH sshd_config](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html)
- [sudoers](https://manpages.debian.org/trixie/sudo/sudoers.5.en.html) and [cvtsudoers](https://manpages.debian.org/trixie/sudo/cvtsudoers.1.en.html)
- [nft](https://manpages.debian.org/trixie/nftables/nft.8.en.html)
- [Linux IP sysctl parameters](https://github.com/torvalds/linux/blob/master/Documentation/networking/ip-sysctl.rst)
- [journald.conf](https://manpages.debian.org/trixie/systemd/journald.conf.5.en.html), [timesyncd.conf](https://manpages.debian.org/trixie/systemd-timesyncd/timesyncd.conf.5.en.html)
- [chronyc](https://manpages.debian.org/trixie/chrony/chronyc.1.en.html), [rsyslog.conf](https://manpages.debian.org/trixie/rsyslog/rsyslog.conf.5.en.html)
- [snmpd.conf](https://manpages.debian.org/trixie/snmpd/snmpd.conf.5.en.html), [UnattendedUpgrades](https://wiki.debian.org/UnattendedUpgrades)
- [CIS Ubuntu Linux benchmark](https://www.cisecurity.org/benchmark/ubuntu_linux)
