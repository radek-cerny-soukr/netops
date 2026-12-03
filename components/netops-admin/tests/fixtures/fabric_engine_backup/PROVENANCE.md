# Fabric Engine 9.3.1.0

The running and startup fixtures are allowlisted structural lines from real
Privileged EXEC output on a virtual 5520-24T, image FEGNS3.9.3.1.0.GA.
Running was read with `show running-config | no-more` and startup with
`more /intflash/config.cfg`, advancing the pager on the client.
The excerpts omit all device identifiers, addresses, credentials and other
unneeded lines. Tests use them as a reduced, framed configuration. They are
not copies of the complete capture.

The identity, software and boot-choice fixtures are the selected ACLI fields
from the same read. `sftp-list.txt` preserves the virtual switch's OpenSSH
SFTP listing shape for the regular startup file. The timestamp is normalized.

The secret-bearing, malformed and changed samples in the tests are derived
from these fixtures and use invented values.

[Extreme Networks Fabric Engine 9.3 configuration backups](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/backing_up_configuration_files.shtml)
