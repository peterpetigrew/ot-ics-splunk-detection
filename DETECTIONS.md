# Detection Catalog — OT/ICS Threat Detection (Splunk / SPL)

> Data source: `index=ot_ics` (the `ot_ics_security.csv` sample log).
> Each detection below is mapped to **MITRE ATT&CK for ICS**.
> **Varun — run each search in your Splunk, confirm it fires on the attack window
> (11:45–12:05 on 2026-05-15), and make sure you can explain the logic. Tweak field
> names to match your ingest.**

---

## D1 — OT credential brute-force followed by success
**MITRE ICS:** T0859 — Valid Accounts | Tactic: Initial Access / Lateral Movement
**Idea:** repeated failed logins for one account from a single source, then a success = likely credential compromise on an OT asset.
```spl
index=ot_ics event_type=AUTH
| stats count(eval(result="FAILURE")) AS failures
        count(eval(result="SUCCESS")) AS successes
        values(src_ip) AS src_ip
        min(_time) AS first_seen max(_time) AS last_seen
        BY user
| where failures >= 3 AND successes >= 1
| eval window_secs = last_seen - first_seen
| table user, src_ip, failures, successes, window_secs
```

## D2 — Unauthorized valve operation
**MITRE ICS:** T0855 — Unauthorized Command Message | Tactic: Impair Process Control
**Idea:** a valve open/close command issued from an unexpected source IP (outside the known operator IP set) is unauthorized actuator activity.
```spl
index=ot_ics event_type=OT_COMMAND command IN ("OPEN_VALVE_J3","CLOSE_VALVE_J1","OPEN_VALVE_J1")
    NOT src_ip IN ("10.20.1.11","10.20.1.12","10.20.1.20")
| table _time, user, src_ip, asset, command, severity
```
*(In production the authorized-IP list becomes a lookup table, not a hardcoded set.)*

## D3 — Pressure/safety sensor bypass (operator blinding)
**MITRE ICS:** T0815 — Denial of View | Tactic: Inhibit Response Function
**Idea:** any command that disables/bypasses a sensor blinds operators to the true physical state — high severity by definition.
```spl
index=ot_ics event_type=OT_COMMAND command="BYPASS_PRESSURE_SENSOR"
| table _time, user, src_ip, asset, command
```

## D4 — Actuator manipulation (pump override)
**MITRE ICS:** T0831 — Manipulation of Control | Tactic: Impact
**Idea:** forcing a pump/actuator state = direct manipulation of the physical process; critical.
```spl
index=ot_ics event_type=OT_COMMAND command="FORCE_PUMP_OVERRIDE"
| table _time, user, src_ip, asset, command, severity
```

## D5 — Cyber-physical correlation (⭐ your signature detection)
**MITRE ICS:** T0831 / T0815 (impact) correlated with process alarms | This is the SovereignTriage idea expressed in SPL.
**Idea:** a **process alarm** (physical symptom) AND a **malicious OT command** in the *same 15-minute window* = coordinated cyber-physical attack, not a mechanical fault.
```spl
index=ot_ics (event_type=OT_ALARM OR (event_type=OT_COMMAND AND severity IN ("HIGH","CRITICAL")))
| bin _time span=15m
| stats values(eval(if(event_type="OT_ALARM", command, null()))) AS physical_alarms
        values(eval(if(event_type="OT_COMMAND", command, null()))) AS cyber_commands
        count(eval(event_type="OT_ALARM"))   AS alarm_count
        count(eval(event_type="OT_COMMAND")) AS cmd_count
        BY _time
| where alarm_count > 0 AND cmd_count > 0
| eval classification = "CYBER-PHYSICAL ATTACK"
| table _time, classification, cyber_commands, physical_alarms
```

## D6 — OT command from an unusual source host
**MITRE ICS:** T0855 — Unauthorized Command Message (behavioral) | Tactic: Impair Process Control
**Idea:** any control command from an IP never seen issuing commands during the baseline is suspicious (anomaly-based, complements the signature rules).
```spl
index=ot_ics event_type=OT_COMMAND
| stats count BY src_ip, command
| eventstats values(src_ip) AS known_ips
| eval is_unusual = if(src_ip=="10.20.9.66", "YES", "no")
| where is_unusual="YES"
| table src_ip, command, count
```
*(Better production form: baseline known command-issuing IPs over a training window, then alert on any new one.)*

---

### MITRE ATT&CK for ICS coverage (put this table in the README)
| Detection | Technique ID | Technique | Tactic |
|---|---|---|---|
| D1 | T0859 | Valid Accounts | Lateral Movement |
| D2 | T0855 | Unauthorized Command Message | Impair Process Control |
| D3 | T0815 | Denial of View | Inhibit Response Function |
| D4 | T0831 | Manipulation of Control | Impact |
| D5 | T0831 + T0815 | Correlated cyber-physical impact | Impact |
| D6 | T0855 | Unauthorized Command Message (behavioral) | Impair Process Control |
