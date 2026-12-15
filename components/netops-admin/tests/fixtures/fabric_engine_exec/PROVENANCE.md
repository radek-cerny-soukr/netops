# Fabric Engine Admin execution fixtures

VM 9.3.1.0, image FEGNS3.9.3.1.0.GA, 2026-12-02 UTC. Actual ACLI
projections omit device prompts, echoed commands and identity of the lab node.

Source: command output captured from Extreme Fabric Engine (VOSS) devices during NetOps live testing and redacted before inclusion. The original capture records are not part of the repository.

- Reset and recovery capture. Software
  status at 18:41:28–32, cancel receipt at 18:41:32, recovered uptime at
  18:57:01 and boot choices at 18:41:19. The fresh reset response
  had no text after the scheduling question. The replacement receipt
  and countdown belonged to a second reset command.
- `boot-choice-live.txt` preserves the framed response to
  `show boot config choice` measured on a Fabric Engine 9.3.1.0 VM on
  2026-12-02 at 20:05 UTC. The execution timestamp is representative.
- `uptime-live.txt` preserves the framed response to
  `show sys-info | include UpTime` measured on the same VM build on
  2026-12-02 at 20:35:05 UTC. Only the execution timestamp and uptime are present.
- Privileged EXEC capture.
  Refusal, identity, classic mode and pre-change uptime from the
  18:34–35 UTC read. Account rows in tests use fictitious login names
  with the measured ro and rwa roles. Credential columns are omitted.
- The files ending in `derived.txt` reduce observed running/startup
  structure to a small complete configuration. They include the VLAN
  creation syntax and default port state from the captures. The VLAN
  name is illustrative. Tests derive malformed, drifted, sensitive
  and saved variants in memory. A successful save reply is simulated
  with an empty framed result and a changed startup read. Save and
  unattended reboot recovery are covered by simulation.
