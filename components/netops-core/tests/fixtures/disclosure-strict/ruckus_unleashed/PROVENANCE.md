# Ruckus Unleashed `show config`: port check of the strict allowlist

Golden outputs of the released allowlist and the standard text of the same captures, for
`tests/test_disclosure_strict_ruckus.py`.

## Captures (`captures/`)

- `real-helper.out`: copy of `components/netops-helper/tests/fixtures/ruckus_wireless_network_services/show_config.out`
  (real `show config` of an R610, Unleashed 200.15.6.212.27, anonymized, secret values replaced by
  `FAKE-SECRET-NN`; sha256 `354c8e9405bd4931eb2d5aca3b4d59f7979ae868a752f8c6978c23ce9c675af6`).
- `real-auditor.out`: copy of `components/netops-auditor/tests/fixtures/ruckus-unleashed-live/show_config.out`
  (live read of the same model, anonymized; sha256 `fc2e0f79b334257b875fd27991b33afe1f89b4d25803066f3e3ea9d119647d14`).
- the other files are derived from them by `tests/support/ruckus_port_golden.py inputs` (terminal sequences,
  indented lines that look like headings, odd headings and top-level settings, secret labels and public states, no device echo, blank lines, an indented line before the first heading as the first line and after the
  echo, another echo) and replies that are not a configuration (`refused`: a CLI error text, `unrecognized`: the
  refusal the read recognises, `empty`, `pager`: a pager prompt alone, `noise`: terminal controls, blank and
  stray indented lines). The `CANARY-9f3k2-value-*` strings are synthetic.

## Golden outputs (`v1.0.17/`)

The text the released 1.0.17 returned for each capture on the `config_read` path: `ruckus_config_allowlist(capture)`
followed by the response redaction (`redact_response`, as `_redact_output`). The script also checked on every
capture that CRLF input changes nothing and that the `ssh_read config_settings` path (`redact_ruckus_secrets`, then
the allowlist) gives the same text.

`v1.0.17/read-gates.out` holds, per capture, the verdict of the two reads of the released tree after the device
reply: `config_read=` `ok`, `device_cli_error` (`engine._cli_refused`) or `incomplete_output`
(`wifi_parse.parse_ruckus_config` over the allowlisted text found public sections missing or lines unparsed), and
`config_settings=` `empty` (the CLI refusal replaced the reply by an empty text) or `allowlist`. The captures with a
refused `config_read` are the replies that are not a configuration; the strict view refuses them.

- tag `v1.0.17` (tag object `5791f7d11a9b3e00770ecf516f05bc4c1c4adbcf`, commit `54fb2d102bbb04590448bd44b2ae2deb5fd34648`),
  bundle `ref/v1.0.17.bundle` (sha256 `dae381d28cbae2d1f52dc155951a11d165f82698f19e03aae20eaf61fbb3db9b`)
- image `release/engine-regression.Dockerfile` (Python 3.15.2, `/testenv/bin/python`), `--network none`

## Standard text (`standard-1.0.19/`)

`ruckus_config_allowlist(capture)` of the 1.0.19 tree (the text the 1.0.19 configuration read stores; this tree's
`sanitize_ruckus.py` keeps the `Dynamic PSK = Enabled|Disabled` state that the device log rules masked), and
`read-gates.out` of that tree.

## Regeneration (from the repository root)

```sh
git fetch ref/v1.0.17.bundle 'refs/tags/*:refs/tags/*'
git archive --prefix=w17/ v1.0.17 components/netops-core/src components/netops-helper/src | tar -x -C /tmp
S=components/netops-core/tests/support/ruckus_port_golden.py
F=components/netops-core/tests/fixtures/disclosure-strict/ruckus_unleashed
python -B $S inputs --out $F/captures \
    --helper components/netops-helper/tests/fixtures/ruckus_wireless_network_services/show_config.out \
    --auditor components/netops-auditor/tests/fixtures/ruckus-unleashed-live/show_config.out
PYTHONPATH=/tmp/w17/components/netops-core/src:/tmp/w17/components/netops-helper/src \
    python -B $S project --response-redaction --captures $F/captures --out $F/v1.0.17
PYTHONPATH=components/netops-core/src:components/netops-helper/src \
    python -B $S project --captures $F/captures --out $F/standard-1.0.19
sha256sum $(cd $F && find captures v1.0.17 standard-1.0.19 -name '*.out' | sort | sed "s|^|$F/|")
```

Run on PC-Radek on 2026-12-10 in the image above; every file listed below came out byte for byte as committed
(the files of the first generation and the new captures alike), so the table below is the check.

## sha256 of every fixture file

| file | sha256 |
| --- | --- |
| `captures/ansi.out` | `b002bc12b34b20c44af62c1c839ae1823cac24ae752d135b10eb9ed26e35b62a` |
| `captures/empty.out` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `captures/indented-after-echo.out` | `8a8095a648488bb323c042e7a26416e05f09ca0e64c59e4ee97435046697c45a` |
| `captures/indented-first.out` | `0a1f6f64bdff4fb317006145f30416e542d15a653b49e70effe191b05603ba7f` |
| `captures/labels.out` | `8a931155bbb6267d19f2a0eeadefba86e70a3797e9b06f508db87a18032fb209` |
| `captures/lookalike.out` | `6b142e565e4c1d077b024088944642b8339e95490272fd365bb6912218c51d41` |
| `captures/no-echo.out` | `f1441df6fff2270c0e09e8c3243afc657f2b6e1d1105b06c03089a68d91e2277` |
| `captures/noise.out` | `d5a399fc14c47c2356e8df53b9085ffeb4c6ba8d0daec7e096bbb19e449e4a47` |
| `captures/odd-headings.out` | `22be4924d2d4c833d1e7bc715005c50420ee2d889740c93eb3b28417207ba2dc` |
| `captures/other-command.out` | `8819f177cc4da45190047b96cee9fb80a279956a8f57ab93feed617c8393be13` |
| `captures/pager.out` | `be93e8e407de5dc5fc50c66e00e80374925587ef614a585e662b1f097d0b5a46` |
| `captures/real-auditor.out` | `fc2e0f79b334257b875fd27991b33afe1f89b4d25803066f3e3ea9d119647d14` |
| `captures/real-helper.out` | `354c8e9405bd4931eb2d5aca3b4d59f7979ae868a752f8c6978c23ce9c675af6` |
| `captures/refused.out` | `d724b20c7de13fcc1ea9c8634289f5afe739cb9de2cbe918838f59670ded1c34` |
| `captures/unrecognized.out` | `1113e1d567d79283c5fad53c0f27058d0b66207ed7e4243dacd74874b0da433b` |
| `standard-1.0.19/ansi.out` | `8a95a9830d8d4e705c730be6623c97a302ecb1adaa7768c161f639222c5f556f` |
| `standard-1.0.19/empty.out` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `standard-1.0.19/indented-after-echo.out` | `b82dda6c20d0a38866d88ff14c56acd3ea9a54487ac8d0f0bf1269efaa4e8759` |
| `standard-1.0.19/indented-first.out` | `5e692858e61d7e8fb42cf97e4ed959a184db40867de187d5c23cf2deb065e031` |
| `standard-1.0.19/labels.out` | `fb312a138edf8d3cca98a1ace8c1c0715cdd5830aab8eaad6a24a49f043e6fa8` |
| `standard-1.0.19/lookalike.out` | `af467c3c99848303bda5722508e543a0d2a4873a9a10bc9ec8b304434ebe4ba0` |
| `standard-1.0.19/no-echo.out` | `5d0e129656a1ab878206c66e4f8a9175164dba3d120ccc3024357ebc75eda9aa` |
| `standard-1.0.19/noise.out` | `71f32a3ff4b085a066b7bddb3110b5816288116f2ac66034e86bab0da5d23d5a` |
| `standard-1.0.19/odd-headings.out` | `8da7ea4814bdf20c54cbce6a0709ba4e4c8462a928e0bedc87c34d44bbbd014e` |
| `standard-1.0.19/other-command.out` | `fa740c2f1aa68d662670cf3fd8baaf0e66dff7218a09cd49831e492e61a0385a` |
| `standard-1.0.19/pager.out` | `ba18cb5d6b21be0bef33f0fde4ce9f91a8a1b5b3f67b16b04930033970b89e95` |
| `standard-1.0.19/read-gates.out` | `972dc33d93f93d988d0067b03db7f5802a9afbb5f9a661d266d44bb5837cbd26` |
| `standard-1.0.19/real-auditor.out` | `593dbe7bb62ae676169cd5f25d09f97cd1c42c598466b083f64bcac538c53fa7` |
| `standard-1.0.19/real-helper.out` | `4e2329b202c8915be1d6f8a28f65b6f3a0935dcae0f6610d2ee8ec69a05c1e90` |
| `standard-1.0.19/refused.out` | `d724b20c7de13fcc1ea9c8634289f5afe739cb9de2cbe918838f59670ded1c34` |
| `standard-1.0.19/unrecognized.out` | `1113e1d567d79283c5fad53c0f27058d0b66207ed7e4243dacd74874b0da433b` |
| `v1.0.17/ansi.out` | `eba1e20a52c98a704f68ea661f3b5ec46aa6c7567e25ddc91a10552018dc5c23` |
| `v1.0.17/empty.out` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `v1.0.17/indented-after-echo.out` | `4ab9a01afc8ad1c194cfeadc3efc3f3956c9a4b39bc6052f8cc98e54c6b6a56b` |
| `v1.0.17/indented-first.out` | `2a3a7d497a6ff5c8a2693686a0db5e2acc5be4db7a64edad8d66ef332db032fd` |
| `v1.0.17/labels.out` | `d233b3fbfec852b8e8d1ccebdf2299ebf4332855cdabc1ea866373c2627b8a75` |
| `v1.0.17/lookalike.out` | `6cfa15a87a9a8d660fa8800a872322433ef8b3a6008521cce7e17c5721750265` |
| `v1.0.17/no-echo.out` | `f13752bac88a7de5f3ed533a5531f7dc2836c13b88d8c7109f60e37732483152` |
| `v1.0.17/noise.out` | `71f32a3ff4b085a066b7bddb3110b5816288116f2ac66034e86bab0da5d23d5a` |
| `v1.0.17/odd-headings.out` | `ea8baba5614def9b9951c1f843f31a9f9054bd4241a9b4241aaf196c645aefd9` |
| `v1.0.17/other-command.out` | `ee60dfa2fe83bc644b4c1ae3bb9a4f6ec5e3f283a869695fd636d5c0ce4f8a81` |
| `v1.0.17/pager.out` | `425edb8990d2318ec5abe7b7b663af2ed9fe8a21874a65a0e9bec76db1cabd29` |
| `v1.0.17/read-gates.out` | `349f2460989ef255ab01bfca37f72185c546eba885c5f786a5475ff15b53fccd` |
| `v1.0.17/real-auditor.out` | `ed6039fc9cad45342bcee502ae381d0f8f3eaa067a01838f98f4e9820dc7c72a` |
| `v1.0.17/real-helper.out` | `7bfa832ad7f116b9647470ffb1adcf40716cb013f754183233ad35bffc10db16` |
| `v1.0.17/refused.out` | `ff3e8de4e1d4563b9038fdf99661b2ea25992521a22eca022b07c9a620f8281b` |
| `v1.0.17/unrecognized.out` | `425edb8990d2318ec5abe7b7b663af2ed9fe8a21874a65a0e9bec76db1cabd29` |
