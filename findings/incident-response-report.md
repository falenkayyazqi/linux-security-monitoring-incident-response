# Incident Investigation & Response Report
## SSH Brute-Force Detection and Automated Response with Wazuh

**Language:** English | [Versi Bahasa Indonesia](incident-response-report.id.md)

## 1. Executive Summary

A controlled SSH brute-force simulation was conducted in a VMware lab. Kali Linux (`192.168.82.130`) sent repeated authentication attempts to the Ubuntu SSH service (`192.168.82.129`) using username `user` and incorrect passwords. The Ubuntu endpoint was monitored by Wazuh Agent `ubuntu-falen`, connected to the Wazuh server at `192.168.82.131`.

Wazuh generated a level-10 alert under rule `5763` and triggered the `firewall-drop` Active Response. Ubuntu firewall inspection showed `DROP` rules for the source IP. The Active Response log later recorded a `delete` command after the configured 180-second timeout. Final verification found no active block, while SSH and the Wazuh Agent remained active. SSH hardening was also restored, including `PasswordAuthentication no` and `MaxAuthTries 3`.

Hydra reported `0 valid password found`. The reviewed artifacts contained no successful authentication event or related privilege-escalation evidence. This conclusion is limited to the available lab evidence and review period.

## 2. Lab Architecture and Agent Status

```text
Kali Linux — 192.168.82.130
        |
        | Controlled SSH authentication simulation
        v
Ubuntu endpoint — 192.168.82.129
        |
        | Wazuh Agent: ubuntu-falen (ID 001)
        v
Wazuh Server — 192.168.82.131
  ├── Wazuh Manager
  ├── Wazuh Indexer
  └── Wazuh Dashboard
```

All addresses are private and belong to the lab. Kali is the simulation source, Ubuntu is the monitored endpoint and location of the firewall response, and Wazuh provides centralized event monitoring and analysis.

### Initial dashboard

![Wazuh Dashboard before agent registration](../evidence/screenshots/00-wazuh-dashboard-before-agent.png)

*Evidence: Wazuh Dashboard at lab address `192.168.82.131` before agent registration.*

### Agent registration and status

![Terminal output showing ubuntu-falen as Active](../evidence/screenshots/01-wazuh-agent-active-terminal.png)

*Evidence: Wazuh terminal output showing `ubuntu-falen` with Active status.*

![Wazuh Dashboard showing agent ID 001 and endpoint 192.168.82.129](../evidence/screenshots/02-wazuh-agent-active-dashboard.png)

*Evidence: Wazuh Dashboard showing agent `ubuntu-falen`, ID `001`, endpoint `192.168.82.129`, with Active status.*

## 3. Detection

The Wazuh Agent forwarded Ubuntu authentication telemetry to the Wazuh server. The alert and installed rule definition showed these parameters:

| Parameter | Value |
|---|---|
| Rule ID | `5763` |
| Rule description | `sshd: brute force trying to get access to the system. Authentication failed.` |
| Rule level | `10` |
| Rule frequency / timeframe | `8` events / `120` seconds |
| Source IP | `192.168.82.130` |
| Target endpoint | `192.168.82.129` |
| Target username | `user` |
| Service | SSH |
| MITRE ATT&CK | `T1110 — Brute Force` |
| Agent | `ubuntu-falen` (`001`) |

The incident log contains eight `Failed password` entries from the source IP between approximately `13:41:06` and `13:41:08 WIB`. Wazuh Threat Hunting displayed the rule `5763` alert on 11 October 2026 at `13:41:07.779 WIB`.

### Rule definition in the installed ruleset

![Wazuh rule 5763 definition](../evidence/screenshots/03-wazuh-rule-5763-ruleset.png)

*Evidence: Installed rule `5763` definition, including its frequency and timeframe.*

### Raw Ubuntu authentication events

![Failed SSH password attempts in auth.log](../evidence/screenshots/05-ubuntu-auth-log-failed-passwords.png)

*Evidence: Ubuntu `auth.log` entries showing failed SSH password attempts from `192.168.82.130`.*

### Alert in Threat Hunting

![Wazuh rule 5763 brute-force alert](../evidence/screenshots/06-wazuh-bruteforce-alert.png)

*Evidence: Threat Hunting result showing rule `5763`, level `10`, and agent `ubuntu-falen`.*

### Alert details

![Expanded Wazuh alert details](../evidence/screenshots/07-wazuh-alert-details.jpg)

*Evidence: Alert details showing the source IP, target username, rule frequency, and MITRE ATT&CK `T1110`.*

**Why did the alert fire on the fourth attempt?**

Although the rule frequency was set to 8 events, the alert fired on the fourth distinct failed attempt. The alert's `full_log` points to the event at `13:41:06.530677`, with source port `57296`.

The `previous_output` and `full_log` fields in `active-responses-excerpt.log` show why: each of the first four attempts appeared twice, once in journald format (`Oct 11 06:41:06 ...`) and once in `auth.log` format (`2026-10-11T13:41:06...+07:00`). The agent configuration collected both sources, so Wazuh counted each underlying event twice.

The inspected configuration excerpt contains:

```text
190:    <location>/var/log/auth.log</location>
198:    <location>journald</location>
223:    <location>/var/log/auth.log</location>
```

This duplicate collection had not been corrected before the simulation. The alert therefore reflects the lab configuration at the time of testing.

## 4. Investigation

The investigation correlated the Wazuh alert with Ubuntu authentication logs, Hydra output, firewall state, and endpoint verification. The reviewed artifacts included:

- Wazuh Dashboard / Threat Hunting for the rule ID, level, username, source IP, timestamp, and MITRE ATT&CK metadata.
- `/var/log/auth.log` and `source-ip-investigation.log` for failed authentication and pre-authentication connection events.
- Hydra output to review the password-testing result.
- `active-responses-excerpt.log` and the terminal screenshot to inspect the `firewall-drop` invocation.
- `iptables -S` output to review the firewall rules.
- `response-verification.txt` to check SSH, Wazuh Agent, hardening settings, and active-block status.

### Hydra simulation output

![Hydra result and nc check in the Kali terminal](../evidence/screenshots/04-hydra-no-valid-password.png)

*Evidence: Hydra reported `0 valid password found`. The same screenshot also contains the `nc` check.*

The identified source IP, `192.168.82.130`, belongs to the Kali VM in this lab. The tested username was `user`, not `test` from the separate Phase 1 simulation.

No `Accepted password` or `Accepted publickey` event from that source was found in the reviewed log excerpt. The available artifacts also showed no related privilege-escalation evidence. This assessment is limited to the evidence reviewed and is not a comprehensive proof that every possible impact was absent.

## 5. Impact Assessment

- **Authentication outcome:** Hydra reported `0 valid password found`. The reviewed authentication log excerpt contains failed authentication events.
- **Privilege escalation:** No related privilege-escalation evidence was found in the reviewed artifacts.
- **Service availability:** SSH and the Wazuh Agent were `active` during final verification. The Kali screenshot also shows TCP/22 as `open`, but its capture time is not visible.
- **Scope:** This was a controlled lab simulation. The available evidence does not indicate an impact on a production system.

## 6. Containment

After the rule fired, Wazuh Active Response invoked `firewall-drop`. The Ubuntu terminal screenshot shows `active-response/bin/firewall-drop: Starting` and `iptables` rules that drop traffic from `192.168.82.130`.

![Active Response and firewall DROP rules](../evidence/screenshots/08-active-response-firewall-drop.png)

*Evidence: Active Response log and `iptables DROP` rules for source IP `192.168.82.130`.*

This confirms that a temporary source-IP block was applied at the endpoint. The response restricted traffic from the identified source for a limited period; it does not replace SSH hardening or credential security.

## 7. Recovery

The Active Response configuration used a timeout of `180` seconds. The available recovery evidence shows:

- `response-verification.txt` records `No active block` for the source IP.
- `active-responses-excerpt.log` records the `delete` command for `firewall-drop` at `13:44:08 WIB`, approximately 181 seconds after the block started at `13:41:07 WIB`.
- Final endpoint verification shows that SSH and the Wazuh Agent were `active`.
- SSH hardening was restored to `PasswordAuthentication no` and `MaxAuthTries 3`. The saved `PerSourcePenalties` value is also present in the verification file.

The Kali screenshot shows TCP/22 as `open`. The message `inverse host lookup failed: Host name lookup failure` refers to reverse-DNS lookup, while the following output reports TCP/22 as `open`. However, the screenshot does not show when `nc` was run, so it cannot establish the exact time connectivity returned after the block expired.

Kali uses `America/New_York` (UTC-4), while Ubuntu and Wazuh use WIB (UTC+7), an 11-hour difference. Hydra's displayed times (`02:40:52–02:42:34` on Kali) correspond to `13:40:52–13:42:34 WIB`. This falls between the Ubuntu markers in `incident-start.txt` (`13:40:33 WIB`) and `incident-end.txt` (`13:43:01 WIB`). A later connection from the same source appears in `auth.log` at `13:44:26 WIB`, after the `delete` command. This is consistent with the `nc` check, but does not prove that they were the same connection.

## 8. Limitations

- The lab uses one Ubuntu endpoint as the monitored host and one Kali VM as the simulation source.
- It does not include enterprise-scale multi-endpoint correlation, identity-provider integration, centralized ticketing, or a separate SOAR platform.
- Kali uses UTC-4, while Ubuntu and Wazuh use WIB (UTC+7). Ubuntu and Wazuh timestamps are therefore the primary reference for the incident timeline.
- The rule fired on four distinct failed attempts rather than eight because events were collected from two log sources. The `localfile` configuration was not changed and the simulation was not repeated.
- Conclusions are limited to the available logs and screenshots. The absence of evidence in this limited set does not rule out every possible impact.

## 9. Lessons Learned

The lab demonstrates the workflow:

**Detection → Triage → Investigation → Containment → Verification → Recovery → Reporting**

Phase 1 uses Python to correlate failed authentication events from a local log and generate JSON alerts. Phase 2 adds centralized event collection, Wazuh rule-based detection, and temporary firewall containment.

The exercise also shows how SSH hardening and monitoring complement each other. Hardening reduces exposure to repeated authentication attempts, while the SIEM identifies patterns that match detection rules and can trigger a verifiable response.

A key investigation lesson is to validate alerts against raw logs. Comparing `full_log` and `previous_output` with `auth.log` revealed that the same event was collected through two log sources, affecting the rule-frequency count.
