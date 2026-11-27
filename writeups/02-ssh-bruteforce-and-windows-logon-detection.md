# Writeup 02 — SSH Brute-Force & Windows Failed Logon Detection

## 1. Objective

Detect authentication brute-force activity and suspicious account creation across both **Kali Linux (SSH)** and the **monitored Windows endpoint (Windows Security Event Logs)** using custom Wazuh correlation rules in `/var/ossec/etc/rules/local_rules.xml`.

---

## 2. Why Built-in Decoders Are Enough Here

Unlike custom application logs, both **OpenSSH (`sshd`)** and **Windows Eventchannel** already ship with rich built-in decoders in `/var/ossec/ruleset/decoders/`:

- **SSH logs** -> decoded by `sshd` (`srcip`, `srcuser`, `dstuser`). Built-in rules `5716` and `5760` fire on individual failed SSH authentications.
- **Windows Security Events** -> decoded by `windows_eventchannel` (`win.system.eventID`, `win.eventdata.ipAddress`, `win.eventdata.targetUserName`). Built-in rule `60122` fires on Event ID `4625` (failed logon), and `60109` fires on Event ID `4720` (new user created).

Therefore, we do **not** need custom decoders in `local_decoder.xml` for these two log sources — we build **custom correlation and alerting rules** in `local_rules.xml`.

---

## 3. Custom Rules Explained

See [rules/local_rules.xml](../rules/local_rules.xml):

### A. SSH Brute-Force (`100100` & `100101`)
- **Rule `100100` (Level 5):** Matches `<if_sid>5716, 5760</if_sid>` to tag individual SSH authentication failures in our custom group (`custom_ssh_auth`).
- **Rule `100101` (Level 10):** Uses `<if_matched_sid>100100</if_matched_sid>` with `frequency="5"` and `timeframe="60"`, plus `<same_source_ip />`. When the same source IP fails 5 times within 60 seconds, Wazuh escalates to a high-severity brute-force alert mapped to **MITRE ATT&CK `T1110.001`**.

### B. Windows Failed Logon / RDP Brute-Force (`100110`) & Account Creation (`100111`)
- **Rule `100110` (Level 10):** Correlates built-in Windows Event ID `4625` (`<if_matched_sid>60122</if_matched_sid>`) using `<same_field>win.eventdata.ipAddress</same_field>` with `frequency="5"` and `timeframe="60"`.
- **Rule `100111` (Level 8):** Hooks built-in Event ID `4720` (`<if_sid>60109</if_sid>`) to flag newly created local Windows accounts (`T1136.001`) with both `targetUserName` and `subjectUserName`.

---

## 4. Testing & Attack Simulation

### Step 1: Validate with `wazuh-logtest` on Kali
Run:
```bash
sudo /var/ossec/bin/wazuh-logtest
```
Paste a sample SSH failure from [test-logs/sample_logs.txt](../test-logs/sample_logs.txt) 5 times in a row:
```text
Nov 27 23:10:01 kali sshd[4120]: Failed password for invalid user admin from 192.168.56.105 port 54321 ssh2
```
Expected progression:
- Attempts 1–4 trigger **Rule `100100`** (Level 5).
- Attempt 5 triggers **Rule `100101`** (Level 10 — SSH Brute-force detected).

### Step 2: Simulate Windows Failed Logons
From Kali (or another VM), attempt 5+ invalid RDP or SMB logins against the monitored Windows host, or trigger failed local logins on Windows:

```bash
# Example SMB failed auth test from Kali against Windows IP
hydra -l administrator -P /usr/share/wordlists/fasttrack.txt smb://<WINDOWS_IP> -t 4
```
> Only run brute-force tests against your own isolated lab VMs.

### Step 3: Verify Alerts in Kali & Wazuh Dashboard
```bash
sudo grep -E '"id":"10010[0-9]|"id":"10011[0-9]' /var/ossec/logs/alerts/alerts.json | tail -n 10
```
In the **Wazuh Dashboard** (`https://<KALI_IP>`), navigate to **Threat Hunting** -> filter by `rule.id: 100101` or `rule.id: 100110`.
