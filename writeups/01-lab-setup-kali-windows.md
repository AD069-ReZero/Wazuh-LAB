# Writeup 01 — Wazuh Lab Setup: Kali Linux Manager + Windows Endpoint Agent

## 1. Overview & Topology

In this lab, **Kali Linux** runs the **Wazuh central components** (Wazuh Manager, Wazuh Indexer, and Wazuh Dashboard), and a **Windows machine** runs the **Wazuh Agent** to stream Windows Security/System/Application Event Logs (and optional web/application logs) to Kali for real-time detection and alerting.

| Role | Host OS | Key Ports | Primary Config Path |
| :--- | :--- | :--- | :--- |
| **Wazuh Manager** | Kali Linux | `1514/tcp` (Events), `1515/tcp` (Enrollment), `443/tcp` (Dashboard) | `/var/ossec/etc/ossec.conf` |
| **Wazuh Agent** | Windows 10/11 | Outbound to `<KALI_IP>:1514` & `1515` | `C:\Program Files (x86)\ossec-agent\ossec.conf` |

---

## 2. Where Rules & Decoders Are Located on Kali Linux

A common point of confusion in Wazuh is knowing which files to read versus which files to edit.

### Editable Custom Files (Write Here)
- **Custom Decoders:** `/var/ossec/etc/decoders/local_decoder.xml`
- **Custom Rules:** `/var/ossec/etc/rules/local_rules.xml`
- **Manager Configuration:** `/var/ossec/etc/ossec.conf`

You can also create additional `*.xml` files inside `/var/ossec/etc/decoders/` and `/var/ossec/etc/rules/`, because `/var/ossec/etc/ossec.conf` loads those directories inside `<ruleset>`:

```xml
<ruleset>
  <!-- Default ruleset (do NOT edit directly) -->
  <decoder_dir>ruleset/decoders</decoder_dir>
  <rule_dir>ruleset/rules</rule_dir>

  <!-- User custom ruleset (edit these) -->
  <decoder_dir>etc/decoders</decoder_dir>
  <rule_dir>etc/rules</rule_dir>
</ruleset>
```

### Read-Only Built-in Ruleset (Reference Only)
- **Built-in Decoders:** `/var/ossec/ruleset/decoders/` (e.g., `0310-ssh_decoders.xml`, `0380-windows_decoders.xml`, `0370-web_accesslog_decoders.xml`)
- **Built-in Rules:** `/var/ossec/ruleset/rules/` (e.g., `0095-sshd_rules.xml`, `0575-win-base_rules.xml`, `0580-win-security_rules.xml`, `0245-web_rules.xml`)

> **Important:** Never modify files inside `/var/ossec/ruleset/` directly — Wazuh upgrades overwrite them. Instead, override or chain off built-in rules by using `<if_sid>` or `overwrite="yes"` inside `/var/ossec/etc/rules/local_rules.xml`.

### Useful Commands on Kali Linux

```bash
# Check Wazuh Manager service status
sudo systemctl status wazuh-manager

# List connected agents (verify your Windows agent is Active)
sudo /var/ossec/bin/agent_control -l

# Test custom decoders and rules interactively
sudo /var/ossec/bin/wazuh-logtest

# View live alerts written by the manager
sudo tail -f /var/ossec/logs/alerts/alerts.json

# View manager engine errors (e.g., XML syntax mistakes)
sudo tail -n 50 /var/ossec/logs/ossec.log

# Restart manager after editing local_decoder.xml or local_rules.xml
sudo systemctl restart wazuh-manager
```

---

## 3. Windows Agent Configuration & Verification

1. Edit `C:\Program Files (x86)\ossec-agent\ossec.conf` (run Notepad or VS Code **as Administrator**). See [windows-agent-ossec.conf.example](../configs/windows-agent-ossec.conf.example).
2. Ensure `<server><address>` points to your **Kali Linux IP address**.
3. Verify `Security`, `System`, and `Application` `<localfile>` blocks use `<log_format>eventchannel</log_format>`.
4. Restart the Windows service from an **Administrator PowerShell**:

```powershell
Restart-Service -Name WazuhSvc
Get-Service -Name WazuhSvc
```

5. Check agent connection logs on Windows if it does not appear as `Active` on Kali:

```powershell
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 30
```

6. On Kali, confirm the Windows agent is connected:

```bash
sudo /var/ossec/bin/agent_control -l
```

---

## 4. Exporting Existing Rules/Decoders from Kali into This Repo

If you already wrote custom rules or decoders on your Kali VM, inspect and copy them into this repository so your lab stays version-controlled:

```bash
# Inspect what you currently have on Kali
sudo cat /var/ossec/etc/decoders/local_decoder.xml
sudo cat /var/ossec/etc/rules/local_rules.xml
ls -la /var/ossec/etc/decoders/ /var/ossec/etc/rules/
```

Then either sync them via `scp` to your Windows host (`Wazuh-LAB/decoders/` and `Wazuh-LAB/rules/`) or commit directly from your Kali/Windows workflow.
