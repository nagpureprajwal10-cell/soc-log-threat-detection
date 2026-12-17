# soc-log-threat-detection
Python-based SOC Log Analysis &amp; SSH Brute-Force Detection Engine with MITRE ATT&amp;CK Mapping and Incident Response Playbook

# SOC Log Analysis & SSH Brute-Force Detection Engine

A lightweight Python-based Security Operations Center (SOC) log analysis tool that parses Linux `/var/log/auth.log` files using regular expressions to detect **SSH brute-force attacks**, identify **potential account compromises** (failed attempts followed by a successful login), map findings to **MITRE ATT&CK**, and export structured JSON/CSV incident triage reports.

---

## Features
- **Regex Log Parsing:** Extracts timestamps, source IPs, and targeted usernames (`root`, valid users, and invalid user probes) from raw SSH authentication logs.
- **Threshold-Based Brute-Force Detection:** Configurable failure threshold (default: `5` attempts) to filter out benign user typos and flag automated password-guessing bursts.
- **Compromise Correlation:** Automatically escalates alerts from `HIGH` to `CRITICAL` if a source IP logs an `Accepted password` event after crossing the failed-login threshold.
- **MITRE ATT&CK Mapping:** Tags detected incidents with **T1110 (Brute Force)** and **T1110.001 (Password Guessing)**.
- **Structured Reporting:** Exports triage-ready `soc_alerts.json` and `soc_alerts.csv` files inside `reports/`.

---

## Usage
```bash
git clone [https://github.com/nagpureprajwal10-cell/soc-log-threat-detection.git](https://github.com/nagpureprajwal10-cell/soc-log-threat-detection.git)
cd soc-log-threat-detection
python3 log_detector.py -f sample_auth.log -t 5 -o reports
```

---

## Demo Output
![SOC Log Detector Terminal Output](demo_output.png)

### Sample Alert Summary (`reports/soc_alerts.csv`)
| source_ip | failed_count | targeted_users | successful_login_after_fails | severity | mitre_attack | first_seen | last_seen |
|---|---|---|---|---|---|---|---|
| `198.51.100.77` | 5 | `ubuntu` | `True` | **CRITICAL** | `T1110.001 (Password Guessing) -> Successful Login` | Dec 17 09:14:02 | Dec 17 09:14:14 |
| `203.0.113.45` | 6 | `admin, oracle, root, test` | `False` | **HIGH** | `T1110 (Brute Force)` | Dec 17 09:12:14 | Dec 17 09:12:25 |

*(Benign traffic from `192.168.1.15` with 1 failed password typo before a valid login is automatically ignored.)*

---

## Sample JSON Output (`reports/soc_alerts.json`)
```json
[
  {
    "source_ip": "198.51.100.77",
    "failed_count": 5,
    "targeted_users": "ubuntu",
    "successful_login_after_fails": true,
    "severity": "CRITICAL",
    "mitre_attack": "T1110.001 (Password Guessing) -> Successful Login",
    "first_seen": "Dec 17 09:14:02",
    "last_seen": "Dec 17 09:14:14"
  },
  {
    "source_ip": "203.0.113.45",
    "failed_count": 6,
    "targeted_users": "admin, oracle, root, test",
    "successful_login_after_fails": false,
    "severity": "HIGH",
    "mitre_attack": "T1110 (Brute Force)",
    "first_seen": "Dec 17 09:12:14",
    "last_seen": "Dec 17 09:12:25"
  }
]
```

---

## Incident Response Playbook (SSH Brute-Force / Compromise)

### 1. Identification & Triage
- Review the flagged `source_ip`, `failed_count`, and `successful_login_after_fails` status in `reports/soc_alerts.json`.
- Treat any alert with `severity: CRITICAL` (successful login after brute-force failures) as an active **Account Compromise** incident.

### 2. Containment
- **Block attacking IPs** at the host firewall (`ufw` / `iptables`) or perimeter firewall:
  ```bash
  sudo ufw deny from 198.51.100.77 to any port 22
  sudo ufw deny from 203.0.113.45 to any port 22
  ```
- **Terminate active unauthorized sessions** on the affected host (`who`, `w`, `pkill -u ubuntu`) and lock or reset the compromised account's credentials immediately.

### 3. Eradication & Investigation
- Inspect command history, newly added SSH keys (`~/.ssh/authorized_keys`), cron jobs (`crontab -l`), and unauthorized `sudo` users created after the compromise timestamp.
- Preserve original `/var/log/auth.log` copies with SHA-256 hashes for forensic review.

### 4. Recovery & Hardening
- Disable password-based SSH authentication (`PasswordAuthentication no`) and root login (`PermitRootLogin no`) in `/etc/ssh/sshd_config`.
- Enforce **SSH key-based authentication**, deploy **Fail2ban** to auto-ban repeat offenders, and restrict port `22` access via VPN or IP allowlists.

---

## Disclaimer
The IP addresses (`198.51.100.77`, `203.0.113.45`) and log entries in `sample_auth.log` are synthetic RFC 5737 documentation examples created for educational, detection-engineering, and portfolio demonstration purposes.
