# FortiADC-KVM 7.6.7 build0676 interface counters

`diagnose netlink device` read live on 2026-11-25 in one held SSH session (read-only commands,
the trailing prompt removed). The VM had just been started. Besides the configured ports `port1`
to `port5`, the kernel table lists `lo`, `haport0`, `bond0` and tunnel and queue devices; `haport0`
shows six transmit drops.
