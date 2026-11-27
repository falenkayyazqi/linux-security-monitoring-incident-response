# SSH Authentication Monitoring & Brute-Force Detection

**Language:** English | [Versi Bahasa Indonesia](detection-analysis.id.md)

## Objective

Build a lightweight Python log monitor that reads Ubuntu's `/var/log/auth.log` and detects SSH brute-force patterns.

The monitor covers:

- Failed SSH authentication
- Successful SSH authentication
- Brute-force attempts based on failure counts within a sliding time window
- Sudo activity as supporting security telemetry

## Detection Configuration

- Log source: `/var/log/auth.log`
- Threshold: 5 failed authentication attempts
- Time window: 5 minutes
- Correlation key: source IP + username
- Analysis period:
  - Start: `2026-09-25T17:59:00+07:00`
  - End: `2026-09-25T18:04:30+07:00`

## Simulation

Authentication activity was generated from the Kali Linux VM:

- Source IP: `192.168.82.130`
- Target Ubuntu server: `192.168.82.129`

The simulation generated failed SSH authentication attempts against usernames `admin`, `root`, and `test`.

The `test` account received six failed password attempts during the analysis period. Five failures within the sliding time window were enough to reach the detection threshold. The simulation also generated one successful SSH authentication using public-key authentication for account `user`.

## Detection Results

For the defined analysis period, the detector recorded:

- Failed logins: 10
- Accepted logins: 1
- Sudo commands: 0
- Alerts raised: 1

The alert was **`BRUTE-FORCE ATTEMPT`**, with these details:

- Source IP: `192.168.82.130`
- Target username: `test`
- Detection time: `2026-09-25T18:01:56.577144+07:00`
- Failed attempts within 5 minutes: `5`

## Authentication Analysis

The failed events were associated with password authentication attempts. The successful event had these attributes:

- Username: `user`
- Source IP: `192.168.82.130`
- Authentication method: `publickey`

The detector therefore did not classify the successful public-key login as a successful password authentication.

## Evidence

Supporting evidence is stored in `evidence/`:

- `ssh-auth-log.txt` — filtered SSH authentication events from the simulation period
- `monitor-output.txt` — Python detector console output
- `alerts.json` — structured detection result
- `sudo-activity.txt` — sudo activity from the same analysis period

## Limitations

This is a lightweight host-based monitoring exercise, not a replacement for a production SIEM or IDS/IPS. The detector reads a local authentication log and applies a threshold-based rule. It does not provide:

- Centralized log collection
- Persistent alerting
- Automated response
- IP reputation analysis
- Cross-host correlation
- Advanced behavioral detection

## Security Considerations

SSH password authentication was enabled temporarily for the controlled lab simulation. After testing, the SSH configuration was restored and verified with `PasswordAuthentication no`. The SSH service was also checked and remained `active` after the configuration was restored.

## Conclusion

The lab demonstrates a basic SOC workflow:

1. Generate controlled authentication activity.
2. Collect authentication logs.
3. Parse relevant SSH events.
4. Correlate failures by source IP and username.
5. Apply threshold-based detection.
6. Generate a structured alert.
7. Preserve supporting evidence.
8. Restore the server to its hardened configuration.
