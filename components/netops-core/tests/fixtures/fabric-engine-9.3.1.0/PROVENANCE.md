# Fabric Engine ACLI fixtures

Live source is a GNS3 VM running Fabric Engine **9.3.1.0** on image
`FEGNS3.9.3.1.0.GA`, with virtual SysDescr `5520-24T-FabricEngine`.
Captured via pinned interactive SSH on 2026-12-02 UTC. Physical hardware and
9.3.3.0 have no live evidence here.

| Fixture | Command | Role, mode at capture | CLI outcome | Form |
|---|---|---|---|---|
| sys-info.txt | `show sys-info \| include SysDescr` | ro, User EXEC, 19:07:37 | prompt, no pages | SysDescr projection |
| software.txt | `show software \| no-more` | ro, User EXEC, 19:07:37 | prompt, no pages | release and commit-field projection |
| cli-info.txt | `show cli info` | ro, User EXEC, 19:07:37 | prompt, no pages | pager settings projection |
| accounts.txt | `show cli username \| no-more` | ro, User EXEC, 19:07:38 | prompt, no pages | first two columns, local login names replaced |
| refused.txt | `show boot config flags \| include enhancedsecure` | ro, Privileged EXEC, 19:07:38 | ACLI invalid input | diagnostic and caret |
| boot-flags.txt | `show boot config flags \| include enhancedsecure` | rwa, Privileged EXEC, 19:08:11 | prompt, no pages | exact enhanced secure mode flag |
| boot-choice.txt | `show boot config choice \| no-more` | rwa, Privileged EXEC, 19:08:11 | prompt, no pages | primary config-file and backup-config-file |
| running-port-excerpt.txt | `show running-config module port` | rwa, Privileged EXEC, 19:08:11 | prompt, seven pages | allowlisted lines for one interface |
| running-isis-excerpt.txt | `show running-config module isis` | rwa, Privileged EXEC, 19:08:12 | prompt, two pages | allowlisted boundaries and IS-IS mode transitions |
| running-vlan-excerpt.txt | `show running-config module vlan` | rwa, Privileged EXEC, 19:08:11 | prompt, two pages | allowlisted boundaries and section headers only |

The live fixtures listed above are projections and carry no claim of section completeness.
The replay uses a sanitized prompt hostname, recorded User and Privileged EXEC
shapes, the pager marker `--More-- (q = quit) `, the repeated backspace-space-backspace
erase, and logout exit 255 with SSH disconnect reason 7. The test composes these
with captured payloads and synthetic timing. The global config prompt was observed
in the preceding lab capture. Nested prompt samples follow the vendor
[CLI mode reference](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.4%20User%20Guide/fe_9.4_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/cli_command_modes.shtml).

The `*-structure-derived.txt` pair is synthetic. It combines ACLI framing
and context forms with sample object IDs, names and addresses. The startup
fixture models the confirmed framing of a previously captured selected boot
file. This task performed targeted `show` reads only. The context forms are
drawn from the vendor's [Layer 3 VSN example](https://documentation.extremenetworks.com/FABRICENGINE/SW/902/FabricEngineUserGuide/GUID-E82DFE64-CC91-46F6-ABE7-FF478698A18D.shtml),
[MLT commands](https://documentation.extremenetworks.com/Fabric%20Engine%20and%20VOSS%20v9.2%20RESTCONF%20API%20Guide/Switch_Operating_Systems/VOSS_and_Fabric_Engine/restconf_developer_guide/topics/MLT_CLI_Commands.shtml),
and [I-SID commands](https://documentation.extremenetworks.com/Fabric%20Engine%20and%20VOSS%20v9.2%20RESTCONF%20API%20Guide/Switch_Operating_Systems/VOSS_and_Fabric_Engine/restconf_developer_guide/topics/I_SID_CLI_Commands.shtml).

## Read-only table captures

The same 9.3.1.0 firmware was queried through pinned SSH as `ro` in
Privileged EXEC on 2026-12-02 UTC. An empty input after each command reproduced
its final prompt. The captures omit headers and rows outside the selected
lines. MAC addresses and VLAN IDs in the FDB rows were replaced with example
values. The replay uses the recorded pager count and replaces the prompt
hostname.

| Fixture | Command | UTC | Pager prompts | Projection |
|---|---|---|---:|---|
| vlan-basic-absent.txt | `show vlan basic 4094` | 19:51:26 | 0 | Invalid-input diagnostic and caret |
| vlan-basic-selected.txt | `show vlan basic 1` | 19:52:16 | 0 | Table title |
| vlan-basic-all.txt | `show vlan basic` | 19:52:17 | 0 | Table title and total |
| ip-route-all.txt | `show ip route`, `show ip route 0.0.0.0` | 19:52:17–18 | 0 | Table title and identical zero totals |
| vlan-mac-all.txt | `show vlan mac-address-entry` | 19:52:19 | 1 | Table title, four selected rows and `10 out of 10` |
| vlan-mac-selected.txt | `show vlan mac-address-entry port 1/1` | 19:52:20 | 0 | Table title, four selected rows and `4 out of 8` |

`sys-info-vsp-pwr-vendor.txt` projects the `SysDescr` line from page 193 of
[Administering VSP Operating System Software 6.1](https://documentation.extremenetworks.com/VOSS/SW/61x/NN47227-600_AdminVOSS_6.1_ADG_Dec2017.pdf#page=193).
It exercises identity syntax independently of the 9.3.1.0 live captures.

## Full running and startup configurations

Each `snapshot-NN-running.txt` and `snapshot-NN-startup.txt` pair was captured
from a separate GNS3 VM running **9.3.1.0**, build `FEGNS3.9.3.1.0.GA`.
Pinned SSH used an RWA account in Privileged EXEC after `enable`. The commands
were `show running-config` and `more /intflash/config.cfg`. Both returned the
Privileged EXEC prompt with 47 pager prompts answered by spaces. The capture
window was 20:21:04–20:21:14 UTC on 2026-12-02.

All four pairs independently matched on the original sequence of 145 command
lines between `config terminal` and `end`, including those two delimiters.
The comparison ran in memory and ignored comments, empty lines and trailing
whitespace. The fixtures retain all command lines, mode transitions and
section boundaries. They omit the terminal echo and pager controls. Addresses,
object IDs, names, timestamps and card identifiers were replaced. Other
comment values were masked. `password hash sha2` specifies the hash algorithm.
No credential operands appeared in the captures.

The vendor documents [running configuration framing](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.4%20User%20Guide/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/viewing_configurations.shtml),
[management configuration modes](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.4%20User%20Guide/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommoncreatemgmtinterfacecli.shtml)
and [QoS queue profiles](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.4%20User%20Guide/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommonconfiguringqueueprofilecli.shtml).

## SHA-256 and sizes of sanitized files

```text
1d0ac7fad2f0e4063541a3d957f90f40a7807e77a7689208eed62f3e50e0ce8d  accounts.txt  68 bytes
47ae2b13ae8d07c93cfe40e3e32490ba6bed06bc55d25740e46403745e2a0050  boot-choice.txt  107 bytes
a4727fc454aaddf4e87347b65f0a3becdb1fc8131073f425e1bfd732d0c3baf2  boot-flags.txt  32 bytes
968604a34246038ee1a5a4a856994b553133e6bbf89557135bfc2f30c2e27148  cli-info.txt  44 bytes
d1bd1a0757342e3edef1e5e3547ec3de68851eded5d62e55ae682760477f600f  ip-route-all.txt  144 bytes
38636f1b7c04a7017610d032c98949c4a705d6407108a56bebbab6454583953a  refused.txt  42 bytes
667efd0ec5a67cc8cc365e9c8c7a6698faf450fbba701337d96dfd175a601762  running-isis-excerpt.txt  136 bytes
6b4dce4b6743c108af0a800869091598cce60a5ccaee0d0e0cf4da0073804bdb  running-port-excerpt.txt  67 bytes
b31e13b9bd207ccfa25c71be076acc0f1adb208ab2c07b6453df21c2febab610  running-structure-derived.txt  583 bytes
da5425daf3a751ff12e9e5f8ecd8a2a8219f0968a6141980d4f48b015efd96ce  running-vlan-excerpt.txt  62 bytes
a51b4d18b881f53ed965adc9195260797dc069f1f77cfabffaf34cf9a03144d7  software.txt  172 bytes
3198d142d50e7163bfd45078cbb79fb459032733a4661f216cd6a220c3296b34  startup-structure-derived.txt  588 bytes
41189f040df767b3c26ce5f70f7ae50e460538caa0df9ce4fc42dfdd1b49119b  sys-info-vsp-pwr-vendor.txt  62 bytes
3c112ad31fd05f8c5677b37a7b13a55926cfac5af074d5e3bce13bad2b84e976  sys-info.txt  47 bytes
c01c57c10f44fefa7be05f4a65942e1e19ac357a470984200de2c0ac6351dfb1  vlan-basic-absent.txt  67 bytes
346a971b7ca441dcd73954881df983a41dcea937d53a404715d7b5c1a1820948  vlan-basic-all.txt  99 bytes
b1a8b206eebaa82763c15fd0564296a14aff2794cefc09364824fe4ac66ec55d  vlan-basic-selected.txt  55 bytes
0723e398ce434ce4b0dad652c152b4b6d7330bf4c46d3c6c5ab81fb2d1b1ba7f  vlan-mac-all.txt  362 bytes
7f41065f68b1276fea9159f77009416a241835cf952520ffe12e223f59cfbe34  vlan-mac-selected.txt  360 bytes
3c9dcd43bfadff2fd1782d7b1ae986839e77019324cfadbb2b476a2c79018a56  snapshot-01-running.txt  8913 bytes
14ce4b772450a2d79638e983b2cb683b08d8045bb1256891002837aecbad6e7c  snapshot-01-startup.txt  8650 bytes
bed896404d4f2bb140cf6a0fb203b1e66dff8b5538023bb5fa2a080e0cd3d281  snapshot-02-running.txt  8913 bytes
d452c1c95a0309f608524544a55a82e08257ac8d1f99e5ff555d10bfba457db4  snapshot-02-startup.txt  8650 bytes
e6d6139f10e5933c5b1c844cd56d9c9ab4f09d7d7cca1dc60b09ca8f53485b5c  snapshot-03-running.txt  8913 bytes
760f2548d677e735589ce00c1580d940bda0c2c3cda6cffc080a6796ac7fc187  snapshot-03-startup.txt  8650 bytes
624c0e8fc1141e72c1ec99d072f8ad3fd05f14a5723251a5c39f745d4282f052  snapshot-04-running.txt  8913 bytes
6b5ef73ce09d99b916efb72028bb764e52155344e99f826bbfbae16951343d7d  snapshot-04-startup.txt  8650 bytes
```

`running-vist-smlt-excerpt.txt` projects the vIST and SMLT configuration
added on Fabric Engine 9.3.1.0 in the virtual lab. Indentation and context
exits are reconstructed from the running-config transcript. The addresses
and names are example values.

## Commands after the closing `end`

`running-ip-redistribute.txt` and `running-isis-source-address.txt` are the replies to `show running-config module ip`
and `show running-config module isis` of a virtual 5520-24T on Fabric Engine 9.3.1.0, read on 2026-12-25 UTC in
Privileged EXEC through pinned interactive SSH. The switch redistributed its connected routes into IS-IS. It prints the
sections `... APPLY CONFIGURATIONS`, with `isis apply redistribute direct`, after the closing `end`. The fixtures start
at `config terminal`. The IP address was replaced, and surrounding whitespace, the remains of the pager and repeated
empty lines were removed.

The other redistribution commands of the tests are those of the vendor user guide:
[IS-IS IP Redistribution Policies](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.1%20User%20Guide/GUID-2BA6D676-C5E9-4AF4-823E-8CAA0FB91517.shtml)
(the section `IP REDISTRIBUTE APPLY CONFIGURATIONS`),
[Configure SPBM IPv4 Layer 3 VSN](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.1%20User%20Guide/GUID-D3F3D568-AFF2-4C10-B208-6E6B261B470B.shtml)
and [Configuring interVRF route redistribution for OSPF](https://documentation.extremenetworks.com/VOSS/SW/88/VOSSUserGuide/GUID-44F26CCF-E5C6-4DE6-94B6-983DA15291DB.shtml).

```text
c19ce3fc97b8b7356c33097a3e59ac3b7b437d4f9032e196554f1d41c8465fd5  running-isis-source-address.txt  258 bytes
43ebc242c9141b98da82780d372dd58f6018bb11418dfbb8d4182a4b2e1cce48  running-ip-redistribute.txt  2653 bytes
```
