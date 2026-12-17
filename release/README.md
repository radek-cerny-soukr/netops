# Pre-publication testing kits

Use the candidate artifact directory as input. Place any acceptance reports intended for the kit and their acceptance manifest, if available, alongside the candidate files before assembly. Keep the candidate checksum list there to validate the listed inputs. Use acceptance files from the trusted acceptance run. The assembler calculates their checksums for the TEST signature even when the candidate list has no checksum for them. Set `VERSION` to the candidate version and `TEST_PUBLIC_KEY` to the file containing the TEST public key.

```sh
python3 release/testing_kit.py --version "$VERSION" --candidate candidate/release \
  --test-public-key "$TEST_PUBLIC_KEY" --output testing-kit
```

Sign the assembled `testing-kit/netops-$VERSION-SHA256SUMS` with the TEST key and save its bundle as `testing-kit/netops-$VERSION-SHA256SUMS.test-sigstore.json`. Verify the complete signed kit as described in [TESTING-KIT.md](TESTING-KIT.md) before handing it to testers. The output directory has mode 0700. To hand it to testers using another account, transfer the complete kit to a directory they can read, or transfer an archive and have them extract it as their own account. Reassemble and sign again if the set of reports changes.

## Acceptance before signing

Both the Codex CLI and the Claude Code report must exist and pass before signing. The PowerShell gate refuses signing when either report is missing (`NOT RUN`) or has checks that did not run. For 1.0.24, it also requires the two amd64 installations and the completed amd64 transfer from the pinned 1.0.23 release. Signing also requires an API change declaration for the 1.0.23–1.0.24 pair. The gate rejects the earlier amd64 upgrade report. A supplied Debian arm64 installation must pass as well.

Run the report gate with `--acceptance` and the PowerShell gate with `-CheckOnly` and `-Cosign` on the same assets. Only the release workflow signs the checksum list.

# Vulnerability assessments

`vulnerability-assessments.json` supplies the written assessments shipped with a release. Each record identifies a finding by `id`, `package`, `version` and `type`; coverage requires `exploitable: false` and nonempty `reasoning` and `evidence` strings. These are application applicability assessments, not claims that a vulnerable upstream package was repaired.

A Critical finding whose Grype fix state is `fixed` always blocks release.

A fixable High Alpine package finding can pass only if a written repository assessment lists the platform in `fix_unavailable_for` and the pinned Alpine branch's main index shows that the fix is unavailable for that architecture. Grype must confirm the image platform and Alpine branch. The scan summary and JSON list these exceptions separately with the index timestamp and SHA-256. The gate fetches APKINDEX from the official Alpine CDN over HTTPS with certificate verification, but it does not verify the index signature or freshness. Local indexes supplied with `--apk-index` are for offline tests only. The release assessment check rejects exceptions based on them.

For other package types, a fixable High finding blocks release unless a written assessment documents an unreleased upstream fix with the following fields.

| Field | Required value |
|---|---|
| `fixed_version_not_released` | Boolean `true`; asserts that the reported fix is not available yet. |
| `fix_unavailable_versions` | Nonempty list of version strings matching Grype's `vulnerability.fix.versions` list in any order. A different fix version is not covered. |
| `fix_unavailable_evidence` | HTTPS URL with a host, pointing to evidence that those fix versions have not been released. |
| `fix_unavailable_checked` | Calendar date in `YYYY-MM-DD` form when availability was checked; between 0 and 14 days before the scan/signing day, inclusive. Future dates and timestamps are invalid. |

The exception also requires the exact `id`/`package`/`version`/`type` identity, `exploitable: false`, and nonempty `reasoning` and `evidence`. A genuinely available fix is not eligible: rebuild with the fix instead of renewing the exception. A missing, malformed, expired or mismatched exception still blocks the release.

Daily scans merge the released assessment asset with current repository records. The repository record takes precedence for the same ID, package, version and type, even when its evidence does not apply to the scanned image. After the 14-day validity window, the daily scan fails. Update the dated evidence only while the fix remains unreleased. When the fix becomes available, update the image and rescan. The signing gate independently checks the exception against the signing day.

`historical-vulnerability-assessments.json` holds repository assessments for specific published images outside the candidate assessment asset. The Python gates use the historical record for the exact platform and digest when no current repository record applies. An identity listed in either repository file prevents fallback to the released asset, including when neither repository record applies.

`image_digests` maps platforms to the SHA-256 image digests confirmed by the evidence. Both Python gates require an exact platform and digest match for a scoped record. For OpenSSL, add a platform digest only after recording an ELF and Python bindings probe on that exact image. For `requires: "nul-rejection"`, set `exploitable: false` and add a digest only after the built image passes `tests/v1/test_required_nul_rejection.py`. Evaluate the assessments against the same digests used to collect the evidence. The records in `vulnerability-assessments.json` of this version carry no `image_digests` or `requires`, as in 1.0.13, so they apply to every image with the same finding identity; the probes recorded under `release/evidence/` cover only the images they name.
The Python gates also support `image_bindings`, a nonempty list of `{"architecture": "<arch>", "digest": "sha256:<64 hex>"}`. When both binding fields are present, both must match. The scan gate records the digest and architecture from Grype metadata in `image`. It includes `platform` for `image_digests` only when Grype confirms the digest-pinned reference and the image OS and architecture. `--name linux/<arch>` can fill a missing architecture, and a different architecture makes the gate result `unknown`. `assessment_check.py --image-digest` and `--architecture` can fill missing values for `image_bindings`. A value that differs from the scanned image is an error.
