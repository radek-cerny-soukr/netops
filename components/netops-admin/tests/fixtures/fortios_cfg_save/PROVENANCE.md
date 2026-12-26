FortiGate-VM lab, FortiOS 8.0.3 build0253, 2026-12-25, administrator account over SSH, one command per session.

| File | Command | cfg-save |
|---|---|---|
| `get-automatic.txt` | `get system global \| grep cfg-save` | `automatic` (the default) |
| `get-manual.txt` | `get system global \| grep cfg-save` | `manual` |
| `show-automatic.txt` | `show system global \| grep cfg-save` | `automatic`: no line, `show` leaves out the default |
| `show-manual.txt` | `show system global \| grep cfg-save` | `manual` |

Only the prompt with the host name and the empty lines after the answer were removed; the trailing space of the `get`
answers is kept. The mode was set for the capture and returned to `automatic`. `revert` was not set on a device,
because it restarts the firewall; its tests derive the value from the `manual` answer.
