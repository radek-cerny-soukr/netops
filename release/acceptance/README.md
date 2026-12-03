# Acceptance tooling

The process profile sealer requires `curl` when installing age from GitHub. Downloads retry up to five times with a 10-second delay, a 300-second retry window, a 20-second connection timeout and a 120-second transfer timeout; the curl process has a 330-second overall timeout. The archive and binary SHA-256 pins are checked before age runs. A prolonged outage still fails the installation; rerun the candidate after service recovers.


## Client acceptance reports

Starting with NetOps 1.0.15, the Claude Code and Codex reports must each record the UTC date of their own run in `date`. The report gate (`release/report_gate.py`) requires a valid `YYYY-MM-DD` calendar date, and the release addendum displays the reported date for each client.

## Previous-release upgrade check

`release.env` selects the published 1.0.15 image by digest. Populate `from/` with the 1.0.15 files as described in `release.env`; in a checkout without the tag `v1.0.15`, use its commit `09a3e08651ab30d48859097eef7ecde95a3f32dc` in the `git show` commands. The script reads its settings from the file it is given, and the assignments there replace exported variables of the same name. From `release/acceptance`, edit `TO_IMAGE` (the local 1.0.16 candidate under test), `PORT` and `WORKDIR` in `release.env`, then run `unset NETOPS_IMAGE` and `bash upgrade-check.sh release.env`, so that an exported `NETOPS_IMAGE` cannot replace the two declared images when `DOCKER=docker`. Use a private scratch `WORKDIR` and an unused port. The script generates a per-run NONCE by default. If you supply one, use a unique Compose-safe value. The script creates only its own Compose projects/volumes and removes them and its private work data unless `KEEP=1` is set.

After upgrading from 1.0.15 to 1.0.16, re-enroll every enrolled device outside EOS before its next Admin change. Matching EOS enrollments can carry over temporarily. The upgrade check uses synthetic Admin state and verifies that the backup is restored.

The source instance contains an enrolled Helper target, a synthetic Auditor run with a finding and rule status, and a synthetic completed Admin journal plus request identity. These are local fixtures in the scratch state; no device command is sent and no real change is applied. The check compares role file manifests, MCP responses, version migration audit, second-start behavior, original-volume preservation and rollback. `age_hours` is elapsed time and is normalized like the other time values. The declaration `api-changes-1.0.15-1.0.16.json` records the MCP API changes for the upgrade. The check fails on undeclared differences and stale declarations.

To draft API declarations from retained captures, use the same pointer comparison and canonical fingerprint functions as `verify_state.py`. From `release/acceptance`, run the upgrade check as `KEEP=1 NONCE=draft bash upgrade-check.sh release.env`; it keeps its run directory `upg-draft` under the absolute `WORKDIR` of `release.env` (`/tmp/netops-upgrade-check` as shipped). In the same directory, set `WORK=/tmp/netops-upgrade-check/upg-draft` (adjusted if you changed `WORKDIR`) and run:

```sh
python3 -B generate_api_changes.py "$WORK/from-mcp.json" "$WORK/to-mcp.json" \
  --from-version 1.0.15 --to-version 1.0.16 --reasons api-changes-1.0.15-1.0.16.json --out api-changes-1.0.15-1.0.16.json
```

The compared API is the tools (`tools/list`), the prompts (`prompts/list`, objects `prompt:<name>`) and the server capabilities of the `initialize` result (object `mcp:capabilities`), plus the role responses. The generator holds no release-specific text: `--reasons` names the reviewed reasons, either an earlier declaration (its reason is reused per object and kind) or a JSON object `{"<object> <kind>": "<reason>"}`. A change without a reviewed reason is an error; `--draft` writes a placeholder reason instead, and `verify_state.py` refuses a declaration that still contains one. Review every tool, prompt, capability and response change and its reason, then repeat the full upgrade check with the committed declaration and a fresh nonce. The generator is a review aid; it does not run during verification or automatically accept changes. Missing captures, removed tools, undeclared changes, stale declarations or mismatched value hashes fail. Catalogue responses are collected across every page. Keep raw captures and backups private; exported reports are checked for the synthetic token and password. The optional key `connection` of a declaration lists the lines of `netops connection` that the release changes on purpose, each as `{"from", "to", "reason"}`; `verify_state.py` reads it for the `connection-identical` check. The generator does not derive these lines: it keeps the `connection` key of an existing `--out` file, so regenerating a declaration into the same file preserves it.
