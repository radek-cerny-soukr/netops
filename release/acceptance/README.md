# Acceptance tooling

The process profile sealer requires `curl` when installing age from GitHub. Downloads retry up to five times with a 10-second delay, a 300-second retry window, a 20-second connection timeout and a 120-second transfer timeout; the curl process has a 330-second overall timeout. The archive and binary SHA-256 pins are checked before age runs. A prolonged outage still fails the installation; rerun the candidate after service recovers.


## Client acceptance reports

Starting with NetOps 1.0.15, the Claude Code and Codex reports must each record the UTC date of their own run in `date`. The report gate (`release/report_gate.py`) requires a valid `YYYY-MM-DD` calendar date, and the release addendum displays the reported date for each client.

## Disclosure test

Run the disclosure test on the current tree.

## Offline transfer check

The offline transfer check uses the installed candidate and a fixed export from 1.0.22. To run it against the local 1.0.31 candidate, set `TO_IMAGE=netops-candidate:1.0.31` and `DOCKER` in a copy of `release.env` and run `bash upgrade-check.sh` with that file. The check uses isolated temporary state. It produces no acceptance report and no signed acceptance evidence. A rehearsal cannot serve as release acceptance.

## Transfer runs

For the release transfer, export from the stopped 1.0.30 instance and import into an empty 1.0.31 instance before its first start. Re-enroll each listed Admin device. Keep the unchanged source for [rollback](../../docs/quickstart-1.0.md#rollback).

Transfer runs default to rehearsal mode. For release acceptance, pass `--acceptance` and pin `--image` to the candidate repository and index digest. Each container has a 90-second limit. The report includes redacted measurements and is finalized after cleanup and privacy checks.

## API change declarations

### Expected changes from 1.0.30 to 1.0.31

Use `release/acceptance/api-changes-1.0.30-1.0.31.json` as the sole declaration for API comparison, fixture replay and live checks. Append each intentional change in the same commit as the implementation and update the release changelog. Keep existing entries intact. Other readers and separate lists of exceptions fail the source check.

Use `release.api_changes.read(tree, declaration_path(old, new))` with a Git tree, or `read(None, absolute_path)` for a file. The reader validates the complete document. Check the `from` and `to` versions before comparing. Unknown fields, duplicate keys or changes, and incomplete records are errors.

- The required `changes` array retains the MCP format. Each record names a `tool`, a `kind` (`added`, `removed`, `definition` or `response`) and a `reason`. A `definition` or `response` needs at least one JSON pointer in `added_keys` or `changed_keys` (maps to SHA-256 expectations with optional `value`) or `removed_keys` (a list). Use separate pointers for separate entries. The optional `breaking` flag is boolean. Source-only registrations remain in `source_registrations`.
- Replay and live checks read `document.get("behavior", [])`. Match the exact operation, aspect and pair of JSON values, including their types. Each entry requires `operation`, `aspect`, `before`, `after` and `reason`. Values must differ. A wildcard cannot authorize an aspect. These records never approve an MCP change.
- Optional `families` lists distinct public inventory OS IDs, such as `["exos", "fabric_engine"]`. Omit it for an OS-independent change. Optional `point` names a public feature, such as `link-state`. Keep private task identifiers out of the declaration. MCP entries may also carry these fields, `operation` and `aspect`.
- Use one of `command`, `parser`, `state`, `completeness`, `rejection`, `masking`, `audit` or `firmware_support` for `aspect`. Use lowercase identifiers for operations and feature names.

For example, a replay entry for a revised CLI validation result could look like this.

```json
{
  "operation": "validate_port",
  "aspect": "rejection",
  "before": "invalid_input",
  "after": "invalid_port",
  "reason": "Identify the invalid field in the refusal."
}
```

The legacy capture generator and `verify_state.load_api_changes` accept the original MCP format. Keep extended declarations under manual review and use the shared reader for them.

### Checking MCP changes

The compared API is the tools (`tools/list`), the prompts (`prompts/list`, objects `prompt:<name>`) and the server capabilities of the `initialize` result (object `mcp:capabilities`), plus the role responses. The generator holds no release-specific text: `--reasons` names the reviewed reasons, either an earlier declaration (its reason is reused per object and kind) or a JSON object `{"<object> <kind>": "<reason>"}`. A change without a reviewed reason is an error; `--draft` writes a placeholder reason instead, and `verify_state.py` refuses a declaration that still contains one. The generator is a review aid. It does not run during verification or automatically accept changes.

Review each change and its reason against fresh MCP captures. The offline transfer check (`upgrade-check.sh`) does not validate API declarations.

- From the repository root, run `python3 -B release/api_compare.py --enforce` to compare the previous release tag with the working tree against the committed declaration.
  By default, comparing source trees (Git refs or the working tree) runs catalogue code from both; use `--no-check-catalog` if either is untrusted.
- For served definitions with a single `tools/list` page in each capture, run `python3 -B release/api_compare.py --captures BEFORE AFTER --declaration FILE --enforce`. Use the two capture files for `BEFORE` and `AFTER` and the reviewed declaration for `FILE`.

`api_compare.py --enforce` fails on `FAIL` rows. A declared change absent from the comparison is informational. For capabilities, the capture comparison checks changed paths without checking value hashes.

To check definitions and responses for undeclared changes, stale declarations and mismatched value hashes, use `verify_state.compare_mcp` even for single-page captures. Load the declaration with `verify_state.load_api_changes` and pass the returned items and problems along with both captures and their versions. Require both `tools_ok` and `resp_ok`. Missing captures and removed tools also fail this check.

The capture follows `nextCursor` of `tools/list` and `prompts/list` (the continuation pages are kept as `tools/list_pages` and `prompts/list_pages`); a missing, empty or erroneous list, a list that lacks a tool that a role registers (the required names are read from the product registries of Helper, Auditor and Admin; the source release may lack a tool that the target adds and the declaration lists as `added`), a repeated name, a tool named like a prompt object or the capabilities, a cursor that cycles and a page that was not captured fail the tools check. Catalogue responses are collected across every page; the reply to the call without arguments must be the first rows of the paged catalogue (offset 0, same total and revision), every page continues at the announced `next_offset`, no query repeats, and counts and offsets are integers (a boolean is not a number). Values are compared by JSON type (`true` is not `1`, `null` is not an absent key) and masked as dynamic only at the approved paths and in the approved shape (`/uptime`, `/time`, `/devices/*/age_hours` and similar, the product version at `/version`). `ssh_read_not_enrolled` must carry the refusal `The target alias is not present in the credential vault.` in both captures. A call without a usable reply (HTTP error, transport error, reply of another request id) stays in the capture as that call only and makes only its own comparison incomplete; for `prompts/list` only the explicit JSON-RPC error `-32601` (method not found) or a valid empty list means a server without prompts, and a capture of either side that lacks the call altogether (neither `prompts/list` nor `prompts/list_pages`) fails the tools check as incomplete. The check `rollback-FROM` compares the tool, prompt and capability definitions of the rollback capture with FROM by JSON type, besides the version, the health and the token probe; it does not compare responses. `isError` is compared as sent (`true` is not `1`, `false` is not `0`) in the FROM and TO responses, and every catalogue page and the default reply must carry `next_offset` and the same set of fields. The comparison indexes unstructured error blocks (`isError` without `structuredContent`) of every tool by position, so the JSON inside their `text` is not parsed and dynamic values in it are not normalized; a future error text with dynamic content can therefore give a false FAIL. Keep raw captures and backups private; exported reports are checked for the synthetic token and password. The optional key `connection` of a declaration lists the lines of `netops connection` that the release changes on purpose, each as `{"from", "to", "reason"}`; `verify_state.py` reads it for the `connection-identical` check. The generator derives none of the reviewed sections (`connection`, `source_registrations`, `successful_responses`, `admin_profiles`). It records the fingerprints of the two compared API views (definitions and responses without dynamic values) as `inputs`; an existing `--out` of the same pair of versions keeps all reviewed sections only while its recorded `inputs` equal those of the current run. A changed capture, or sections that were never bound to `inputs`, need a new review: the generator stops and leaves the file unchanged; remove the sections and generate again. The generator checks the existing file's JSON, keys and version pair. It regenerates `changes` and validates the new declaration, including retained sections, before replacing the file atomically. A failed check leaves the file unchanged.
