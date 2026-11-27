# Incident Timeline — SSH Brute-Force Detection and Response

**Language:** English | [Versi Bahasa Indonesia](incident-timeline.id.md)

## Incident Summary

A controlled series of repeated SSH authentication attempts was sent from Kali Linux to Ubuntu in a VMware host-only lab. The activity originated within the lab, not from the public internet.

## Environment

- Simulation source: Kali Linux — `192.168.82.130`
- Target endpoint: Ubuntu (`Falen-Vmware`) — `192.168.82.129`
- Monitoring platform: self-hosted Wazuh — `192.168.82.131`
- Agent: `ubuntu-falen` (ID `001`)
- Target username: `user`
- Monitored service: SSH
- Ubuntu/Wazuh timestamps: WIB (`+07:00`)

## Timeline

| Time (WIB, 11 October 2026) | Event | Evidence |
|---|---|---|
| `13:41:06–13:41:08` | Ubuntu `/var/log/auth.log` recorded eight `Failed password` entries from `192.168.82.130` for username `user`. | `source-ip-investigation.log`, `05-ubuntu-auth-log-failed-passwords.png` |
| `13:41:07.779` | Wazuh Threat Hunting displayed a level-10 alert under rule `5763` for an SSH brute-force pattern. The event identifies agent `ubuntu-falen`, source IP `192.168.82.130`, username `user`, and MITRE ATT&CK `T1110`. The alert's `full_log` points to the fourth failed attempt (`13:41:06.530677`). | `06-wazuh-bruteforce-alert.png`, `07-wazuh-alert-details.jpg` |
| `13:41:07` | Active Response started `firewall-drop`. Ubuntu firewall inspection showed `DROP` rules for source IP `192.168.82.130`. | `08-active-response-firewall-drop.png` |
| `13:43:04–13:43:07` | SSH logs recorded connections from the same source with `Timeout before authentication`. | `source-ip-investigation.log` |
| `13:44:08` | Active Response recorded the `delete` command for `firewall-drop`, approximately 181 seconds after the block was added. The configured timeout was 180 seconds. | `active-responses-excerpt.log` |
| Final endpoint verification | No active block remained. SSH and the Wazuh Agent were still active. A separate Kali screenshot shows TCP/22 as `open`. | `response-verification.txt`, `nc` output in `04-hydra-no-valid-password.png` |
| After the simulation | Verification recorded `PasswordAuthentication no`, `MaxAuthTries 3`, active SSH, an active Wazuh Agent, and no active block for the source IP. | `response-verification.txt` |

**Timestamp note:** This timeline uses Ubuntu and Wazuh timestamps (WIB, UTC+7). The Kali VM uses `America/New_York` (UTC-4), 11 hours behind WIB. Hydra's displayed times (`02:40:52–02:42:34` on Kali) therefore correspond to `13:40:52–13:42:34 WIB`. The screenshot does not show when `nc` was run. The only later connection from that source in `auth.log` was recorded at `13:44:26`, after the block had been removed. This is consistent with the `nc` check, but the screenshot does not establish that they were the same connection.

## Investigation Findings

- Source IP `192.168.82.130` belongs to the Kali VM in this lab.
- The test targeted SSH on Ubuntu `192.168.82.129`, using username `user` with incorrect passwords.
- Hydra reported `0 valid password found`.
- The log excerpt contains eight `Failed password` entries associated with rule `5763`. The alert appeared on the fourth attempt because the agent collected both `/var/log/auth.log` and `journald`. Each event was therefore counted twice toward the rule frequency of 8. See Section 3 of the incident report for details.
- No `Accepted password` or `Accepted publickey` event from that source was found in the reviewed excerpt.
- Final verification found no active source-IP block; SSH and the Wazuh Agent remained active.
- The reviewed artifacts show no related privilege-escalation evidence. This conclusion is limited to the available evidence and time window.

## Initial Attempt and Configuration Restoration

The initial attempt, before the main simulation, left one `Failed password` entry in `attempt1-throttled-auth.log` and did not trigger rule `5763`. Lab notes indicate that OpenSSH controls (`MaxAuthTries` and `PerSourcePenalties`) limited the number of failures during that attempt.

Both controls were temporarily relaxed for the controlled detection simulation and then restored to the hardened configuration. Final verification recorded:

```text
SSH: active
WAZUH AGENT: active
PasswordAuthentication no
maxauthtries 3
ACTIVE RESPONSE BLOCK: No active block
```

The saved `PerSourcePenalties` value also shows that the setting was restored to the hardened configuration used by the system.

## Response Flow

**SSH failures → Wazuh rule 5763 → Active Response `firewall-drop` → temporary source-IP block → timeout and recovery verification → restore hardened SSH configuration.**
