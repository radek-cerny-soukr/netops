# Admin backup samples from the 1.0.22 development tree

These are synthetic files. The expected bytes and public test key are in
`tests/test_backup_format.py`. All addresses belong to
TEST-NET-1, RFC 5737 section 3.
No device was contacted.

The 1.0.22 writers produced these files once with fresh random nonces.
FortiOS used `backup._save` with the header identity and a synthetic serial.
The development sample was resealed with a seven-digit example suffix,
keeping the original payload, model, firmware and build.
IOS used the endpoint and a synthetic SSH fingerprint before the configuration.
IOS, IOS XE, NX-OS, EXOS and both Junos variants used `backup._save` with
their respective platform magic. EOS used `backup_eos._publish`. Fabric
Engine used `backup_fabric_engine.run` with separate running and startup data.
Only Junos needs the original generated filenames here.

Keep these files unchanged when adding a new format.
