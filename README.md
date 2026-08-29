# Linux SSH Brute-Force & Account Compromise Detection (Splunk SIEM)

## Overview
This project documents the ingestion of Linux authentication logs (`/var/log/auth.log`) into Splunk Enterprise to detect brute-force SSH attacks and identify successful compromise attempts following repeated authentication failures.

## Lab Environment
* **SIEM:** Splunk Enterprise
* **Data Source:** Linux Syslog (`sourcetype=syslog` / `facility=authpriv`)
* **Monitored Log File:** `/var/log/auth.log` (Ubuntu/Debian)

---

## Detection Methodology & SPL Analysis

### 1. Ingesting & Identifying Authentication Telemetry
SSH connection attempts generate standard syslog messages. Key events targeted for analysis include:
* **Failed Attempt:** `Failed password for [user] from [IP] port [port] ssh2`
* **Successful Login:** `Accepted password for [user] from [IP] port [port] ssh2`

### 2. High-Volume Failed Authentication Query
To identify external IP addresses conducting brute-force scans, the following SPL aggregates failed login attempts by source IP over a short time window:

```splunk
sourcetype="syslog" "Failed password"
| stats count AS Failed_Attempts BY src_ip, user
| where Failed_Attempts > 10
| sort - Failed_Attempts
