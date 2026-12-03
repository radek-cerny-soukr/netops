# autod scheduler answers (FG-38)

`autod-pending.txt` and `autod-expired.txt` are the answers of `diagnose test application autod 3` on the lab
FortiGate-60F 7.6.8 build3744 on 2026-12-02 (UTC), copied from the anonymized measurement record of the
second review round: a one-shot scheduled stitch `e14r2-n-s`
(cli-script action `e14r2-n-a` with `show system ntp`) before its trigger time (listed with `next scheduled trigger`
and `local hit: 0`) and after it ran (`local hit: 1`, `done: 1`, `trigger expired`). The other stitches are the default
stitches of the device.

`autod-jump-pending.txt` and `autod-jump-fired.txt` (r3, 2026-12-02 UTC, the same FortiGate-60F, one held session of the
key-login lab account, the driver drops empty lines): a one-shot stitch `e14r3-c-s` (action `e14r3-c-a`) scheduled at
04:05:54 local time, read before the clock step (pending, listed with its time) and 15 s after `execute time` moved the
clock 10 minutes past it: the stitch ran about 2 s after the step (`local hit: 1`, `done: 1`, `last trigger`
04:11:22, `trigger expired`). NTP (FortiGuard, ntpsync enable) stepped the clock back within about 50 s; the stitch,
its trigger and action were deleted and the clock was equal to UTC at the end. `execute log display` with logid
0100046600 found no event for this run.
