# OT/ICS Threat Detection with Splunk

Detection-engineering content for an OT/ICS (water-distribution SCADA) environment:
SPL detection rules and a dashboard that surface unauthorized control actions and
**coordinated cyber-physical attacks**, mapped to **MITRE ATT&CK for ICS**.

This is the practical, SIEM-side companion to my deterministic OT/ICS triage work
(basis for my accepted talk at Splunk **.conf26** — *"Bridging the Air-Gap:
Deterministic Threat Triage for OT/ICS using Splunk Telemetry"*).

> ⚠️ **Note:** the dataset here is synthetic test data I generated to build and
> demonstrate the detections in a safe, reproducible way. The detection logic — not
> the data — is the point.

---

## What it detects
Six detections over a realistic SCADA event log, including a multi-stage attack
(credential compromise → unauthorized valve op → sensor bypass → pump override),
distinguished from routine operations.

| # | Detection | MITRE ICS |
|---|---|---|
| D1 | OT credential brute-force → success | T0859 Valid Accounts |
| D2 | Unauthorized valve operation | T0855 Unauthorized Command Message |
| D3 | Pressure/safety sensor bypass | T0815 Denial of View |
| D4 | Actuator manipulation (pump override) | T0831 Manipulation of Control |
| D5 | **Cyber-physical correlation** (alarm + malicious command in same window) | T0831 + T0815 |
| D6 | OT command from an unusual source host | T0855 (behavioral) |

Full SPL in [`DETECTIONS.md`](DETECTIONS.md).

The **D5** correlation is the differentiator: a pressure/flow alarm *with* a malicious
command in the same window is flagged as a cyber-physical attack, versus an alarm with a
clean command log (likely a mechanical fault).

---

## Repo contents
- `ot_ics_security.csv` — sample SCADA security event log (82 events, one attack sequence)
- `gen_ot_logs.py` — generator for the sample log (edit/extend the scenario)
- `DETECTIONS.md` — the six SPL detections + MITRE mapping
- `dashboard.xml` — Splunk dashboard (add after you build it)

## Reproduce
1. Install **Splunk Enterprise (Free)** — 500 MB/day is plenty. (Docker: `docker run -p 8000:8000 -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_PASSWORD=<pw> splunk/splunk:latest`)
2. **Add Data → Upload** `ot_ics_security.csv`; set **index = `ot_ics`**, source type `csv`, and map the `timestamp` field to `_time`.
3. Open **Search**, run each query in `DETECTIONS.md`, and confirm hits in the
   attack window (`2026-05-15 11:45–12:05`).
4. Build a dashboard from the detections (timeline, MITRE technique breakdown,
   correlated cyber-physical events) and export it as `dashboard.xml`.

## Limitations & next steps (honest)
- Synthetic data and a small asset set — a proof of detection logic, not a tuned
  production ruleset.
- Authorized-IP/known-host logic is hardcoded for the demo; production would use
  lookups and a learned baseline over a training window.
- Next: ingest a real OT/ICS dataset, add alert throttling/suppression, and convert
  the SPL into scheduled alerts with notable-event output.

## Author
Varun Sinha — cybersecurity engineer (OT/ICS · AI security · detection).
Speaker, Splunk .conf26. GitHub: github.com/peterpetigrew
