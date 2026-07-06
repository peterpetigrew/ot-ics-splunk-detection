"""
Generate a realistic OT/ICS (water-distribution SCADA) security event log
with normal baseline traffic + one embedded multi-stage attack sequence.
Output: ot_ics_security.csv  (Splunk-ingestable; _time from 'timestamp')

NOTE (Varun): this is TEST data you generate yourself for the detection lab.
Read the sequence below so you can explain exactly what each detection catches.
"""
import csv, random
from datetime import datetime, timedelta

random.seed(7)
START = datetime(2026, 5, 15, 6, 0, 0)

ASSETS = ["PLC_01", "PLC_02", "HMI_01", "SENSOR_PT01", "SENSOR_FT01", "SCADA_SRV"]
OPERATORS = ["operator1", "operator2", "engineer1"]
INTERNAL_IPS = ["10.20.1.11", "10.20.1.12", "10.20.1.20"]
ATTACKER_IP = "10.20.9.66"          # unusual host in the OT segment
ATTACKER_USER = "operator2"          # compromised valid account

rows = []
def add(ts, host, src_ip, user, etype, command, asset, severity, result):
    rows.append({"timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"), "host": host,
                 "src_ip": src_ip, "user": user, "event_type": etype,
                 "command": command, "asset": asset, "severity": severity, "result": result})

# ---------- NORMAL BASELINE (06:00 - 11:40, routine ops) ----------
t = START
while t < datetime(2026, 5, 15, 11, 40, 0):
    r = random.random()
    op = random.choice(OPERATORS); ip = random.choice(INTERNAL_IPS)
    if r < 0.45:
        add(t, "SCADA_SRV", ip, op, "SENSOR", "READ", random.choice(["SENSOR_PT01", "SENSOR_FT01"]), "INFO", "SUCCESS")
    elif r < 0.65:
        add(t, "SCADA_SRV", ip, op, "AUTH", "LOGIN", "SCADA_SRV", "INFO", "SUCCESS")
    elif r < 0.85:
        add(t, random.choice(["PLC_01", "PLC_02"]), ip, op, "OT_COMMAND",
            random.choice(["ADJUST_SETPOINT", "READ_STATUS", "ROUTINE_CHECK"]),
            random.choice(["PLC_01", "PLC_02"]), "LOW", "SUCCESS")
    else:
        add(t, "HMI_01", ip, op, "AUTH", "LOGIN", "HMI_01", "INFO", "SUCCESS")
    t += timedelta(minutes=random.randint(3, 9))

# ---------- ATTACK SEQUENCE (11:45 - 12:05) ----------
# Stage 1: credential brute-force from unusual IP, then success (Valid Accounts)
bt = datetime(2026, 5, 15, 11, 45, 0)
for i in range(4):
    add(bt, "SCADA_SRV", ATTACKER_IP, ATTACKER_USER, "AUTH", "LOGIN", "SCADA_SRV", "MEDIUM", "FAILURE")
    bt += timedelta(seconds=25)
add(bt, "SCADA_SRV", ATTACKER_IP, ATTACKER_USER, "AUTH", "LOGIN", "SCADA_SRV", "MEDIUM", "SUCCESS")

# Stage 2: unauthorized valve operation (Unauthorized Command Message)
add(datetime(2026,5,15,11,48,0), "PLC_02", ATTACKER_IP, ATTACKER_USER, "OT_COMMAND", "OPEN_VALVE_J3", "PLC_02", "LOW", "SUCCESS")
# Stage 3: sensor bypass (Denial of View - blinds operators)
add(datetime(2026,5,15,11,52,0), "SENSOR_PT01", ATTACKER_IP, ATTACKER_USER, "OT_COMMAND", "BYPASS_PRESSURE_SENSOR", "SENSOR_PT01", "HIGH", "SUCCESS")
# Physical effect starts showing as process alarms
add(datetime(2026,5,15,11,58,0), "SCADA_SRV", "10.20.1.20", "system", "OT_ALARM", "PRESSURE_LOW_J3", "SENSOR_PT01", "HIGH", "TRIGGERED")
# Stage 4: actuator manipulation (Manipulation of Control) - direct physical impact
add(datetime(2026,5,15,12,0,0), "PLC_01", ATTACKER_IP, ATTACKER_USER, "OT_COMMAND", "FORCE_PUMP_OVERRIDE", "PLC_01", "CRITICAL", "SUCCESS")
add(datetime(2026,5,15,12,5,0), "SCADA_SRV", "10.20.1.20", "system", "OT_ALARM", "FLOW_ANOMALY_P3", "SENSOR_FT01", "HIGH", "TRIGGERED")

# ---------- NORMAL RESUMES (12:10 - 13:30) ----------
t = datetime(2026, 5, 15, 12, 10, 0)
while t < datetime(2026, 5, 15, 13, 30, 0):
    op = random.choice(OPERATORS); ip = random.choice(INTERNAL_IPS)
    add(t, "SCADA_SRV", ip, op, "SENSOR", "READ", random.choice(["SENSOR_PT01", "SENSOR_FT01"]), "INFO", "SUCCESS")
    t += timedelta(minutes=random.randint(4, 10))

rows.sort(key=lambda x: x["timestamp"])
with open("/home/claude/otlab/ot_ics_security.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["timestamp","host","src_ip","user","event_type","command","asset","severity","result"])
    w.writeheader(); w.writerows(rows)
print(f"generated {len(rows)} events -> ot_ics_security.csv")
