# Writeup 03 — Web Attack Detection (Custom Decoder + Rules)

## 1. Objective

Build and test **both a custom decoder (`/var/ossec/etc/decoders/local_decoder.xml`) and custom detection rules (`/var/ossec/etc/rules/local_rules.xml`)** to detect common web attacks:
- **SQL Injection (SQLi)** (`T1190`)
- **Cross-Site Scripting (XSS)** (`T1190`)
- **Path Traversal / Local File Inclusion (LFI)** (`T1190`)
- **Automated Scanner User-Agents** (`sqlmap`, `nikto`, `gobuster`, `ffuf`, `nuclei`) (`T1595.002`)
- **Directory Busting / 404 Burst** (`T1083`, `T1595.003`)

---

## 2. Custom Decoder Design (`local_decoder.xml`)

When monitoring a custom application, reverse proxy, or formatted web log that Wazuh's built-in `web-accesslog` decoder does not match, we define a custom decoder in [decoders/local_decoder.xml](../decoders/local_decoder.xml).

### Target Log Format
```text
CUSTOM-WEB srcip=192.168.56.105 method=GET uri=/login.php?user=admin'+UNION+SELECT+1,2,3-- status=200 ua="Mozilla/5.0"
```

### Decoder Breakdown
```xml
<decoder name="custom-web-access">
  <prematch type="pcre2">^CUSTOM-WEB\s+</prematch>
  <regex type="pcre2">^CUSTOM-WEB\s+srcip=(\S+)\s+method=(\S+)\s+uri=(\S+)\s+status=(\d+)\s+ua="([^"]*)"</regex>
  <order>srcip, action, url, id, extra_data</order>
</decoder>
```

- `<prematch>`: Ensures only lines starting with `CUSTOM-WEB ` enter this decoder.
- `<regex type="pcre2">`: Uses PCRE2 capture groups to extract 5 fields cleanly.
- `<order>`: Maps those 5 captures onto standard Wazuh fields (`srcip`, `action`, `url`, `id`, `extra_data`) so rules can match them directly with `<url>`, `<id>`, and `<extra_data>`.

> **Bonus:** In [rules/local_rules.xml](../rules/local_rules.xml), rules `100211`–`100213` also cover **standard Apache/Nginx access logs** (via built-in rules `31100` / `31101`) in case you monitor XAMPP/Apache/Nginx directly on your Windows or Kali host.

---

## 3. Detection Rules Summary

| Rule ID | Parent SID | Level | Trigger Condition |
| :--- | :--- | :---: | :--- |
| `100200` | `decoded_as: custom-web-access` | 3 | Base event for custom web logs |
| `100201` | `100200` | 10 | SQLi keywords (`UNION SELECT`, `SELECT ... FROM`, `sleep(`, `benchmark(`, `OR 1=1`) in `url` |
| `100202` | `100200` | 8 | XSS payloads (`<script`, `%3cscript`, `javascript:`, `onerror=`, `onload=`, `alert(`) in `url` |
| `100203` | `100200` | 10 | Traversal / LFI (`../`, `..\`, `/etc/passwd`, `windows/win.ini`, `boot.ini`) in `url` |
| `100204` | `100200` | 8 | Scanner UA (`sqlmap`, `nikto`, `gobuster`, `dirbuster`, `ffuf`, `wfuzz`, `nuclei`, `wpscan`) in `extra_data` |
| `100205` | `100200` | 5 | HTTP `404` status (`<id>^404$</id>`) |
| `100206` | `100205` (matched) | 8 | 15+ `404` responses from same `srcip` within 30 seconds |
| `100211–100213` | `31100, 31101` | 8–10 | SQLi, XSS, LFI for standard Nginx/Apache access logs |

---

## 4. Verification with `wazuh-logtest`

1. Deploy `decoders/local_decoder.xml` and `rules/local_rules.xml` to `/var/ossec/etc/decoders/` and `/var/ossec/etc/rules/` on Kali.
2. Run `/var/ossec/bin/wazuh-logtest`.
3. Paste the SQLi test line from [test-logs/sample_logs.txt](../test-logs/sample_logs.txt):

```text
CUSTOM-WEB srcip=192.168.56.105 method=GET uri=/login.php?user=admin'+UNION+SELECT+1,2,3-- status=200 ua="Mozilla/5.0"
```

4. Confirm **Phase 2** shows `decoder: 'custom-web-access'` with extracted `srcip`, `action`, `url`, `id`, and `extra_data`, and **Phase 3** triggers **Rule `100201`** (Level 10).
5. Restart Wazuh Manager:

```bash
sudo systemctl restart wazuh-manager
```
