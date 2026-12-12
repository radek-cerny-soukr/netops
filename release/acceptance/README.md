# Acceptance tooling

The process profile sealer requires `curl` when installing age from GitHub. Downloads retry up to five times with a 10-second delay, a 300-second retry window, a 20-second connection timeout and a 120-second transfer timeout; the curl process has a 330-second overall timeout. The archive and binary SHA-256 pins are checked before age runs. A prolonged outage still fails the installation; rerun the candidate after service recovers.


## Client acceptance reports

Starting with NetOps 1.0.15, the Claude Code and Codex reports must each record the UTC date of their own run in `date`. The report gate (`release/report_gate.py`) requires a valid `YYYY-MM-DD` calendar date, and the release addendum displays the reported date for each client.

## Disclosure gate of NetOps 1.0.20 (historical)

The 1.0.19 to 1.0.20 disclosure gate was the previous-release check of NetOps 1.0.20. It runs from the 1.0.20 source tree with the locked runtime and test dependencies installed:

```sh
NETOPS_DISCLOSURE_PREVIOUS_TREE=/absolute/path/to/1.0.19 \
  python3 -B release/acceptance/tests/test_upgrade_disclosure.py -v
```

Use a separate source tree or Git archive of 1.0.19, including the component test files. The gate starts each version in a separate process, replays captured IOS and EOS responses at the SSH transport, and carries the old Helper inventory, vault and approved baseline into each candidate run. It checks the upgrade, strict and standard baseline diffs, standard MCP response bytes and the 1.0.19 mode loader after clearing the global and per-device disclosure settings. The gate still declares the versions 1.0.19 and 1.0.20 (`api-changes-1.0.19-1.0.20.json`), so it is not part of the 1.0.22 acceptance. The upgrade check from 1.0.21 is described below. The acceptance tooling suite exercises the byte comparison on its own when no previous tree is supplied.

## Previous-release upgrade check

`release.env` selects the published 1.0.21 image by digest. From `release/acceptance`, populate `from/` with the 1.0.21 files using the `git show` commands in `release.env`. If the tag or its underlying commit is unavailable locally, fetch it with `git fetch https://github.com/radek-cerny-soukr/netops.git tag v1.0.21`. The annotated tag object `34bd11758812581dfc3111cd12242dd65152ea16` points to commit `4db6677d45b40f48712345fdb72a6c62b612f583`, which can also be used in the `git show` commands. The script reads its settings from the file it is given, and the assignments there replace exported variables of the same name. From `release/acceptance`, edit `TO_IMAGE` (the local 1.0.22 candidate under test), `PORT` and `WORKDIR` in `release.env`, then run `unset NETOPS_IMAGE` and `bash upgrade-check.sh release.env`, so that an exported `NETOPS_IMAGE` cannot replace the two declared images when `DOCKER=docker`. Use a private scratch `WORKDIR` and an unused port. The script generates a per-run NONCE by default. If you supply one, use a unique Compose-safe value. The script creates only its own Compose projects/volumes and removes them and its private work data unless `KEEP=1` is set.

NetOps 1.0.22 accepts Admin enrollments issued by 1.0.21 if the device configuration, administrator accounts, firmware, `notify` and the export status file stay the same. The upgrade check uses synthetic Admin state and verifies that the backup is restored. First start preserves the mode files and the Helper records.

For the 1.0.21 to 1.0.22 transition, `CA-key-token-unchanged` compares `ca.pem` and `server.key` byte for byte. It checks the new formats of `ca.key` (`NETOPS-SEALED`) and `token` (`netops-token/2`), their owner and mode, stability across the second start and successful authentication with the original token over the original CA. `role-data-unchanged` allows encrypted role vaults and the new `gateway/state-key.json`. For these private files `upgrade-check.sh` records only the format in `to-headers.json`.

The source instance contains an enrolled Helper target, a synthetic Auditor run with a finding and rule status, and a synthetic completed Admin journal plus request identity. These are local fixtures in the scratch state; no device command is sent and no real change is applied. The check compares role file manifests, MCP responses, version migration audit, second-start behavior, original-volume preservation and rollback. `age_hours` is elapsed time and is normalized like the other time values. The check requires `api-changes-1.0.21-1.0.22.json` for the MCP API changes. Capture both versions and generate the declaration before running upgrade acceptance. The check fails on undeclared differences and stale declarations.

To draft API declarations from retained captures, use the same pointer comparison and canonical fingerprint functions as `verify_state.py`. From `release/acceptance`, run the upgrade check as `KEEP=1 NONCE=draft bash upgrade-check.sh release.env`; it keeps its run directory `upg-draft` under the absolute `WORKDIR` of `release.env` (`/tmp/netops-upgrade-check` as shipped). In the same directory, set `WORK=/tmp/netops-upgrade-check/upg-draft` (adjusted if you changed `WORKDIR`). Create `api-changes-1.0.21-1.0.22-reasons.json` with reviewed reasons keyed by `"<object> <kind>"`, then run:

```sh
python3 -B generate_api_changes.py "$WORK/from-mcp.json" "$WORK/to-mcp.json" \
  --from-version 1.0.21 --to-version 1.0.22 --reasons api-changes-1.0.21-1.0.22-reasons.json --out api-changes-1.0.21-1.0.22.json
```

The compared API is the tools (`tools/list`), the prompts (`prompts/list`, objects `prompt:<name>`) and the server capabilities of the `initialize` result (object `mcp:capabilities`), plus the role responses. The generator holds no release-specific text: `--reasons` names the reviewed reasons, either an earlier declaration (its reason is reused per object and kind) or a JSON object `{"<object> <kind>": "<reason>"}`. A change without a reviewed reason is an error; `--draft` writes a placeholder reason instead, and `verify_state.py` refuses a declaration that still contains one. Review every tool, prompt, capability and response change and its reason, then repeat the full upgrade check with the committed declaration and a fresh nonce. The generator is a review aid; it does not run during verification or automatically accept changes. Missing captures, removed tools, undeclared changes, stale declarations or mismatched value hashes fail. Catalogue responses are collected across every page. The comparison indexes unstructured error blocks (`isError` without `structuredContent`) of every tool by position, so the JSON inside their `text` is not parsed and dynamic values in it are not normalized; a future error text with dynamic content can therefore give a false FAIL. Keep raw captures and backups private; exported reports are checked for the synthetic token and password. The optional key `connection` of a declaration lists the lines of `netops connection` that the release changes on purpose, each as `{"from", "to", "reason"}`; `verify_state.py` reads it for the `connection-identical` check. The generator does not derive these lines: it keeps the `connection` key of an existing `--out` file, so regenerating a declaration into the same file preserves it.
