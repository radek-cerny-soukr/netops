# FortiGate local tables, 2026-11-27

Read-only CLI captures from a FortiGate 60F (FortiOS 7.6.8 build3744) and an
80F (FortiOS 8.0.2 build0251). The Helper fixture anonymizer replaced MAC
addresses and the terminal framing was removed. The two empty results
share one fixture per command.

| File | Command | Observed output |
|---|---|---|
| `fg60-local-stp.out` | `get system stp list` | One designated port forwarding, four ports down |
| `fg80-local-stp.out` | `get system stp list` | Three ports down |
| `local-fdb-empty.out` | `diagnose netlink brctl name host internal` | Both tables reported zero entries |
| `ospf-neighbors-empty.out` | `get router info ospf neighbor all` | Neither device returned a neighbor |
