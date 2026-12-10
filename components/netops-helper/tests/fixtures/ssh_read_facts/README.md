# ssh_read facts samples

`samples.json` holds one or two complete command outputs for every FortiOS, FortiADC and Linux catalogue query of the
visibility class `facts` (`test_ssh_read_facts.py`). Each sample is the text a test of this component already fed to the
SSH transport (`source` names the test module; the FortiADC session and persistence lists come from
`real/fortiadc/fortiadc-kvm_7.6.7_adc_content_routing_20261117`, first echo line removed). The values are the
anonymised ones of those tests; nothing was edited. `command` is the rendered command and `parameters` the slot values
that belong to it.

Selection: the standard read of the sample hides nothing (no value of a secret class is in it), and the sample
comes from a test that is not about secrets. Ruckus Unleashed and ZoneFlex are not stored here: their captures are the
files under `ruckus_wireless_*`, `real/ruckus_history_20261127` and the PTY transcript of `ruckus-zoneflex`.
