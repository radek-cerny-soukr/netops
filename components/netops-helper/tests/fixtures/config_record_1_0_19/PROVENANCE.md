# Configuration record codec of NetOps 1.0.19

`record_codec.py` holds `_encode_saved_snapshot` and `_decode_saved_snapshot` of
`components/netops-helper/src/netops_helper/configuration.py` of the 1.0.19 tree, unchanged, after a header comment.

**Source.** Commit `2faf1739afc4c95cbaf6a25e02b9da4775e5a492` (`2faf1739`), the last commit of the 1.0.19 tree
(`CHANGELOG.md` `## 1.0.19 - 2026-12-10`); in that commit the two functions start at lines 2270 and 2323 of the
module. The bodies were copied with

    git show 2faf1739:components/netops-helper/src/netops_helper/configuration.py

from the `def` line to the line before the next top-level statement.

**Use.** `tests/test_config_strict.py` checks the SHA-256 of `record_codec.py`, runs both functions in a copy of
the namespace of the current `netops_helper.configuration` and reads the backup records written by the current Helper
with them: the decoder refuses a record with a key that 1.0.19 does not know, and the encoder of 1.0.19 must give
the same bytes for the loaded record.
