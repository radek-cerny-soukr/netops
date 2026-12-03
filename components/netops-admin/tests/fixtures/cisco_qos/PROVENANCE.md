Captured from a scoped IOS XE 17.18.2 running configuration after entering
the simple MQC policer with single spaces between arguments. The device
rendered two spaces before `exceed-action`. The policy name was replaced
and trailing whitespace was removed.

The IOS 15.9(3)M12 fixtures capture the running configuration and operational
readback for an 8,000 bps policer. The configured command renders a second
space before `exceed-action`. Operational readback shows the implicit
`bc 1500` burst size. The policy name was replaced.
