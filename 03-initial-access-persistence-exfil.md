# 03 — Initial access, persistence & exfiltration

How MuddyWater gets in, stays in, and gets data out. Patch the entry points, watch the persistence artifacts, and monitor the exfil channels.

---

## Initial access

### Exploited CVEs (patch + watch for exploitation)
MuddyWater scans with Shodan/Nuclei and exploits public-facing edge apps (MITRE **T1190**):

| CVE | Product | Note |
|---|---|---|
| **CVE-2026-1281** | Ivanti EPMM | code injection; mass-scanned with Nuclei |
| **CVE-2026-1731** | BeyondTrust | RCE |
| **CVE-2024-55591** | Fortinet FortiOS | auth bypass — **modified watchTowr PoC used** |
| **CVE-2024-23113** | Fortinet FortiOS | RCE |
| **CVE-2022-42475** | Fortinet FortiOS | RCE |
| **CVE-2025-9316** | SolarWinds N-central | improper access control (RMM — MSP risk) |
| CVE-2025-68613 · 55182 · 52691 · 54068 · 5777 · 34291 | n8n, React2Shell, SmarterMail, Laravel Livewire, Citrix NetScaler, Langflow | scanned/attempted |

Also: **novel SQL injection** against targeted web apps, and **password spraying** of **OWA** and **SMTP** (tools `owa.py`, `patator`).

### Detection
- **Edge-device exploitation:** alert on the public exploitation signatures for the CVEs above; prioritize Fortinet/Ivanti/N-central exposure.
- **Password spraying:** a burst of failed OWA/SMTP auth across **many** accounts from **one** source IP, often low-and-slow (rate-limited). Hunt auth logs for high distinct-username / low-password-variety patterns.
- **FortiGate persistence (high-value):** their modified Fortinet PoC creates a local super-admin named **`FortiSetup`**. **Any FortiGate admin account named `FortiSetup` (profile `super_admin`, vdom `root`) is a compromise indicator.** Sigma `fortisetup_admin_account.yml`.
- The PoC's forged login context embeds **`194.11.246.101`** (ESET-confirmed MuddyWater C&C) — block/alert on it.

---

## Persistence

| Mechanism | Artifact | MITRE | Rule |
|---|---|---|---|
| Tsundere autostart | `HKCU\…\CurrentVersion\Run` → `node` / `.js` | T1547.001 | `sigma/tsundere_persistence.yml` |
| FortiGate admin | `FortiSetup` super_admin account | T1136.001 | `sigma/fortisetup_admin_account.yml` |
| Webshell | Neo-reGeorg ASPX (e.g. `nfud.aspx`) on Exchange/IIS | T1505.003 | `sigma/neoregeorg_webshell.yml` |

**Webshell hunting:** new/unexpected `.aspx` under web roots (especially `aspnet_client/...`), files containing Neo-reGeorg markers, and `w3wp.exe`/`aspnet` spawning `cmd.exe`/`powershell.exe`.

---

## Exfiltration

MuddyWater exfils over the C2 channels **and** several side channels:

| Channel | Detail | MITRE |
|---|---|---|
| **Flask receiver** | `web.py` on **port 10443**, `POST /success` saves uploaded files | T1048 |
| **AWS EC2** | `18.223.24.218` (`ec2-18-223-24-218.us-east-2.compute.amazonaws.com`), POST to `:443/success` | T1567 / T1048 |
| **Wasabi S3** + **put.io** | `rclone` copies from S3 bucket to put.io | T1567.002 |
| **C2 channels** | KeyC2 / PersianC2 file download | T1041 |

Observed exfil was bulk `WebClient.UploadFile` PowerShell loops over directories (e.g. credit-card / personnel shares), targeting EgyptAir data, passports/visas, and **ZKTeco** biometric access-control files.

### Detection
- **`POST /success`** to an external host, or any sustained POST upload to **`:10443`** = exfil signature. Suricata sid 9000012.
- PowerShell `System.Net.WebClient` `.UploadFile(...)` in a loop over file shares (Script Block Logging). Sigma `sigma/powershell_webclient_exfil.yml`.
- `rclone` execution with `wasabi`/`putio` remotes on servers that shouldn't run it.
- Egress to the EC2 exfil host or any Wasabi/put.io endpoint from server subnets.

---

## Victimology (who they target — for risk scoping)
Israel (healthcare, hosting, immigration, intelligence), Jordan (gov webmail), Egypt (EgyptAir), UAE, Portugal (gov Exchange), US, plus the Iranian marketplace BaSalam. Sectors skew to **government, healthcare, immigration/NGO, aviation, and MSPs** (via N-central). If you're an MSP or in those verticals, prioritize this pack.
