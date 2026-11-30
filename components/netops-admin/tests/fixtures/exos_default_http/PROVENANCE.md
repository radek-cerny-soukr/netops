# Default HTTP listener of ExtremeXOS (thttpd)

Read-only captures from 2026-11-25 over SSH exec. No configuration was changed for them.

| Prefix | Device | Release | Account role |
| --- | --- | --- | --- |
| `exosvm-33.6.1.14` | EXOS-VM | 33.6.1.14 | admin (an EXOS `user` account cannot read `show configuration`) |
| `x440g2-12p-10g4-33.7.1.6` | X440G2-12p-10G4 | 33.7.1.6-patch1-11 | admin |
| `x435-8p-4s-33.7.1.6` | X435-8P-4S | 33.7.1.6-patch1-11 | admin |

None of the switches had `enable web http` or `disable web http` in its saved configuration; each had
`enable web https`, so the normal dump prints the `thttpd` module.

| File suffix | Command | Content |
| --- | --- | --- |
| `show-configuration-thttpd.txt` | `show configuration thttpd` | verbatim; the default `enable web http` is not printed |
| `show-configuration-thttpd-detail.txt` | `show configuration thttpd detail` | verbatim; the effective `enable web http` is printed |
| `show-management-web.txt` | `show management` | only the two `Web` lines (filtered by the client); the rest of the answer is not kept |
| `show-process-thttpd.txt` | `show process thttpd` | the last component of the IPv4-shaped process version is masked; the web server process runs |
| `module-headers.txt` | `show configuration \| include "# Module"` | only the header before and after `thttpd`; a later module header follows `thttpd` |
| `module-order.txt` | `show configuration \| include "# Module"` | every module header in the printed order (read again 2026-11-25 ~10:47 UTC; carriage returns removed by the client) |

The kept lines hold no secret, address or host name. The EXOS-VM normal dump
had the same SHA-256 as the configuration used by the earlier enrollment measurement of the same
switch; the dump itself is not copied into the repository.

The Admin audit gate tests (`test_exos_default_http_gate.py`) and the Auditor tests
(`netops-auditor/tests/test_exos_taxonomy.py`, which keeps only synthetic data in its own fixtures) compose `thttpd` modules from these captures with the modules of the existing anonymised
X440 golden dump (`../../golden/exos/33.7.1.6-patch1-11/X440G2-12p-10G4`) and with
the simulated switch of the Admin tests. The `disable web http` variant is derived: a setting that differs from the default is printed by the
normal dump in its module (vendor reference in `components/netops-auditor/docs/exos.md`); the earlier enrollment
measurement on EXOS-VM 33.6.1.14 passed this rule only after `disable web http` was configured.
