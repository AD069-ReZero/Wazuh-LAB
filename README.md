# Wazuh SIEM Home Lab (Kali Linux Manager + Windows Endpoint Agent)

A practical Wazuh SIEM detection engineering lab featuring **Kali Linux** as the **Wazuh Manager** (server, indexer, dashboard) and a **Windows endpoint** running the **Wazuh Agent**, complete with custom decoders, custom detection rules, sample test logs, and step-by-step writeups.

---

## Lab Architecture

```text
+-----------------------------------+          TCP 1514 (Agent Events)         +------------------------------------------+
|        Windows Endpoint           |  ------------------------------------->  |              Kali Linux                  |
|      (Monitored Target VM)        |          TCP 1515 (Enrollment)           |         (Wazuh Manager Server)           |
|                                   |                                          |                                          |
|  - Wazuh Agent Service (WazuhSvc) |                                          |  - wazuh-manager                         |
|  - Eventchannel: Security,        |                                          |    - /var/ossec/etc/decoders/            |
|    System, Application            |                                          |      local_decoder.xml                   |
|  - Optional Web/App Logs          |                                          |    - /var/ossec/etc/rules/               |
|                                   |                                          |      local_rules.xml                     |
|  Config:                          |                                          |  - wazuh-indexer & wazuh-dashboard       |
|  C:\Program Files (x86)\          |                                          |    https://<KALI_IP>:443                 |
|  ossec-agent\ossec.conf           |                                          |                                          |
+-----------------------------------+                                          +------------------------------------------+
```

---

## Where Rules & Decoders Live on Kali Linux

When Wazuh Manager is installed natively on Kali Linux, all rules and decoders reside under `/var/ossec/`:

| Purpose | Path on Kali Linux | Editable? |
| :--- | :--- | :--- |
| **Custom Decoders** | `/var/ossec/etc/decoders/local_decoder.xml` | **Yes** (write your decoders here) |
| **Custom Rules** | `/var/ossec/etc/rules/local_rules.xml` | **Yes** (write your rules here) |
| **Manager Config** | `/var/ossec/etc/ossec.conf` | **Yes** (controls log sources, ports, rule dirs) |
| **Built-in Decoders** | `/var/ossec/ruleset/decoders/` | No (read-only reference; overwritten on upgrade) |
| **Built-in Rules** | `/var/ossec/ruleset/rules/` | No (read-only reference; overwritten on upgrade) |
| **Log Test Tool** | `/var/ossec/bin/wazuh-logtest` | Run interactively to test decoders & rules |
| **Alerts Output** | `/var/ossec/logs/alerts/alerts.json` | Inspect live triggered JSON alerts |

> **Note for Docker setups:** If you run Wazuh via Docker on Kali, the same `/var/ossec/...` paths are inside the `wazuh.manager` container (`docker exec -it <container> bash`).

---

## Repository Structure

```text
Wazuh-LAB/
├── README.md
├── .gitignore
├── configs/
│   └── windows-agent-ossec.conf.example    # Windows Agent config template
├── decoders/
│   └── local_decoder.xml                   # Custom decoders (deploy to /var/ossec/etc/decoders/)
├── rules/
│   └── local_rules.xml                     # Custom rules (deploy to /var/ossec/etc/rules/)
├── test-logs/
│   └── sample_logs.txt                     # Raw sample logs for wazuh-logtest validation
└── writeups/
    ├── 01-lab-setup-kali-windows.md        # Kali Manager + Windows Agent setup & file locations
    ├── 02-ssh-bruteforce-and-windows-logon-detection.md
    └── 03-web-attack-detection.md
```

---

## Implemented Detections

| Rule ID | Level | Scenario | MITRE ATT&CK |
| :--- | :---: | :--- | :--- |
| `100100` | 5 | SSH invalid/failed authentication tracking | `T1110` |
| `100101` | 10 | SSH brute-force burst (5+ failures in 60s from same IP) | `T1110.001` |
| `100110` | 10 | Windows multiple failed logons / RDP brute-force (Event ID `4625`) | `T1110.001` |
| `100111` | 8 | Windows new local user account created (Event ID `4720`) | `T1136.001` |
| `100200` | 3 | Base rule matching custom web access log decoder | — |
| `100201` | 10 | Web SQL Injection (SQLi) attempt detected in URI | `T1190` |
| `100202` | 8 | Web Cross-Site Scripting (XSS) payload detected in URI | `T1190` |
| `100203` | 10 | Web Path Traversal / LFI attempt (`../`, `/etc/passwd`, `win.ini`) | `T1190` |
| `100204` | 8 | Automated web scanner User-Agent (`sqlmap`, `nikto`, `gobuster`, `ffuf`, `nuclei`) | `T1595.002` |
| `100205` | 8 | Directory busting / 404 flood (15+ `404` responses in 30s from same IP) | `T1083`, `T1595.003` |

---

## Quick Deploy on Kali Linux

Copy your decoders and rules into `/var/ossec/etc/`, validate syntax with `wazuh-logtest`, and restart `wazuh-manager`:

```bash
# 1. Back up existing local files
sudo cp /var/ossec/etc/decoders/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml.bak
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak

# 2. Copy repo files into Wazuh Manager
sudo cp decoders/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml
sudo cp rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml

# 3. Fix ownership & permissions (required by Wazuh)
sudo chown wazuh:wazuh /var/ossec/etc/decoders/local_decoder.xml /var/ossec/etc/rules/local_rules.xml
sudo chmod 660 /var/ossec/etc/decoders/local_decoder.xml /var/ossec/etc/rules/local_rules.xml

# 4. Test rules & decoders before restarting
sudo /var/ossec/bin/wazuh-logtest

# 5. Restart Wazuh Manager to apply
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager
```

---

## Writeups Index

1. [Lab Setup: Wazuh Manager on Kali + Windows Agent](writeups/01-lab-setup-kali-windows.md)
2. [SSH Brute-Force & Windows Failed Logon Detection](writeups/02-ssh-bruteforce-and-windows-logon-detection.md)
3. [Web Attack Detection (SQLi, XSS, LFI, Directory Busting)](writeups/03-web-attack-detection.md)
