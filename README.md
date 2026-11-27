# Linux Security Monitoring & Incident Response

A hands-on cybersecurity portfolio project covering Linux authentication monitoring, Python-based detection engineering, centralized monitoring with Wazuh, incident investigation, temporary containment, and recovery verification.

**Language:** English | [Bahasa Indonesia](README.id.md)

## Project Overview

The project has two phases:

- **Phase 1 — Custom Log Detection:** a Python script reads Ubuntu's `/var/log/auth.log`, correlates failed SSH authentication by source IP and username within a sliding time window, and exports alerts as JSON.
- **Phase 2 — Wazuh SIEM / Active Response:** a self-hosted Wazuh deployment collects authentication events from Ubuntu, detects an SSH brute-force pattern, and triggers a temporary firewall response.

## Lab Architecture

```text
Kali Linux — simulation source
192.168.82.130
        |
        | Controlled SSH authentication attempts
        v
Ubuntu endpoint — Falen-Vmware
192.168.82.129
        |
        | Wazuh Agent: ubuntu-falen (ID 001)
        v
Wazuh Server — 192.168.82.131
  ├── Wazuh Manager
  ├── Wazuh Indexer
  └── Wazuh Dashboard
```

All addresses are private IPs within a controlled VMware lab. They are not public internet attack sources.

## Phase 1 — Python Authentication Log Monitor

### Detection configuration

- Log source: `/var/log/auth.log`
- Threshold: 5 failed authentication attempts
- Sliding time window: 5 minutes
- Correlation key: source IP + username
- Analysis range controlled with `--since` and `--until`
- Output: terminal summary and JSON alerts

### Usage

The script requires Python 3.7 or newer and uses only the standard library. To reproduce the result from the saved evidence, run:

```bash
python3 log_monitor.py \
  --log evidence/ssh-auth-log.txt \
  --since 2026-09-25T17:59:00+07:00 \
  --until 2026-09-25T18:04:30+07:00 \
  --threshold 5 --window 5 \
  --output alerts.json
```

To read the live log on Ubuntu, point `--log` to `/var/log/auth.log`. Reading that file requires root privileges or membership in the `adm` group. The `--since` and `--until` options accept ISO 8601 timestamps. Values without a UTC offset are interpreted as local time.

### Results

For the analysis window `2026-09-25T17:59:00+07:00` through `2026-09-25T18:04:30+07:00`, the detector recorded:

- 10 failed SSH authentication events
- 1 accepted SSH authentication event
- 0 sudo commands
- 1 brute-force alert for source IP `192.168.82.130` and username `test`

The accepted authentication event used public-key authentication for account `user`. The detector therefore did not classify it as a successful password login.

Evidence is available in `evidence/monitor-output.txt`, `evidence/alerts.json`, and `evidence/ssh-auth-log.txt`. See the [Phase 1 Detection Analysis](findings/detection-analysis.md) for the objective, configuration, simulation, results, and limitations.

## Phase 2 — Wazuh Detection and Response

The Phase 2 simulation tested username `user` with incorrect passwords. This is separate from Phase 1, which generated an alert for username `test`.

| Parameter | Result |
|---|---|
| Wazuh Agent | `ubuntu-falen` (ID `001`), Active |
| Source | Kali Linux — `192.168.82.130` |
| Target | Ubuntu SSH — `192.168.82.129` |
| Wazuh rule | `5763`, level `10` |
| Rule frequency | 8 events within 120 seconds |
| MITRE ATT&CK | `T1110 — Brute Force` |
| Hydra result | `0 valid password found` |
| Active Response | `firewall-drop` |

### Active agent

![Wazuh Agent shown as Active in the dashboard](evidence/screenshots/02-wazuh-agent-active-dashboard.png)

### Brute-force alert

![Wazuh rule 5763 alert](evidence/screenshots/06-wazuh-bruteforce-alert.png)

### Active Response and firewall block

![Firewall DROP rules applied by Active Response](evidence/screenshots/08-active-response-firewall-drop.png)

The [Incident Investigation & Response Report](findings/incident-response-report.md) covers detection, investigation, impact assessment, containment, and recovery. The event sequence is summarized in the [Incident Timeline](findings/incident-timeline.md).

## Recovery Verification

The saved `evidence/phase2-wazuh/response-verification.txt` records that:

- SSH was `active`.
- The Wazuh Agent was `active`.
- `PasswordAuthentication no`.
- `MaxAuthTries 3`.
- No active firewall block remained for source IP `192.168.82.130`.

The Kali screenshot also shows TCP/22 as `open`. The preceding `inverse host lookup failed` message refers to a reverse-DNS lookup issue, not a failed TCP connection. The screenshot does not show when `nc` was run, so it is not used to establish the exact time connectivity was restored.

The Active Response log records the `delete` command for `firewall-drop` at `13:44:08 WIB`, approximately 181 seconds after the block started at `13:41:07 WIB`. Kali uses `America/New_York` (UTC-4), while Ubuntu and Wazuh use WIB (UTC+7).

## Repository Structure

```text
Linux Security Monitoring & Incident Response/
├── README.md
├── README.id.md
├── log_monitor.py
├── evidence/
│   ├── alerts.json
│   ├── monitor-output.txt
│   ├── ssh-auth-log.txt
│   ├── sudo-activity.txt
│   ├── sshd_config.before-simulation
│   ├── screenshots/
│   │   └── 00–08 — Phase 2 visual evidence
│   └── phase2-wazuh/
│       ├── attempt1-start.txt
│       ├── attempt1-end.txt
│       ├── attempt1-throttled-auth.log
│       ├── incident-start.txt
│       ├── incident-end.txt
│       ├── ssh-incident-auth.log
│       ├── source-ip-investigation.log
│       ├── response-verification.txt
│       ├── active-responses-excerpt.log
│       ├── ossec.conf.before-log-source-fix
│       └── sshd_config.before-incident
└── findings/
    ├── detection-analysis.md
    ├── detection-analysis.id.md
    ├── incident-timeline.md
    ├── incident-timeline.id.md
    ├── incident-response-report.md
    └── incident-response-report.id.md
```

## Scope and Limitations

This is a lab demonstration with one monitored Ubuntu endpoint and one Kali Linux simulation source, not a production SOC deployment. It does not include enterprise identity integration, a centralized ticketing workflow, multi-endpoint correlation, or a separate SOAR platform. All conclusions are limited to the available logs and screenshots.

## Skills Demonstrated

Linux authentication log analysis, Python scripting, threshold-based detection, JSON alert generation, Wazuh Agent/Manager operation, SIEM alert investigation, MITRE ATT&CK mapping, Active Response, firewall verification, incident timeline analysis, SSH hardening, and technical reporting.
