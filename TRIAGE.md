# TRIAGE — Am I Being Attacked Right Now?

A fast, ordered checklist. Work top-down; stop and escalate at the first **CONFIRMED**. Each check links to the rule that automates it.

---

## Tier 0 — The decisive signal (check this first)

> **A server-side `node.exe` resolves an Ethereum contract, then opens `ws://<ip>:3001` in cleartext.**

| Half of the chain | What you'll see | Rule |
|---|---|---|
| **EtherHiding lookup** | `node.exe` → HTTPS `eth_call` (JSON-RPC POST) to a public Ethereum RPC (`eth.llamarpc.com`, `eth.drpc.org`, `rpc.flashbots.net`, …) | `sigma/node_etherhiding_rpc.yml`, Suricata sid 9000002 |
| **C2 connect** | same process → plaintext **WebSocket** (`Upgrade: websocket`) to **tcp/3001** on an external host | `sigma/node_websocket_3001.yml`, Suricata sid 9000001 |

**Both halves on one host within seconds = CONFIRMED Tsundere infection.** Isolate and go to [Response](#response).

---

## Tier 1 — Known infrastructure contact (fastest historical win)

Search firewall / proxy / DNS / NetFlow over your full retention for any contact with the mapped hosts. Full list: [`iocs/ips.csv`](iocs/ips.csv).

| IP | Role | Status |
|---|---|---|
| `185.236.25.119` | Tsundere C2 + operator panel | **LIVE** |
| `45.153.34.146` | Tsundere C2 (listener only) — **NEW** | **LIVE** |
| `85.90.197.26` | FRP relay, ex-C2 — **NEW** | **LIVE relay** |
| `162.0.230.185` | Olalampo core C2 / open dir `:8881` | re-validate |
| `157.20.182.49` | Flask exfil `:10443` / Sliver `:31337` | re-validate |
| `18.223.24.218` | AWS EC2 exfil | re-validate |
| `194.11.246.101` | C&C (ESET) / in Fortinet exploit | re-validate |
| `193.17.183.126` | Tsundere C2 (reported, never enumerated) | unknown |
| `45.140.17.123`, `77.93.155.167` | Tsundere C2 — **NEW** | dormant |
| `104.219.234.251`, `67.220.74.132` | Tsundere C2 — **NEW** | recycled — validate |

Any contact with a **LIVE** host = treat as Tier-0 confirmation and isolate. Contact with dormant/recycled = investigate (may be historical or a reassigned tenant).

---

## Tier 2 — Endpoint footprint (when network telemetry is thin)

Any **one** of these warrants investigation; **two together is strong**.

**2a. Tsundere launch chain** — `wscript.exe`/`powershell.exe` → `node.exe` running a `.js` from a user-writable path. Canonical paths from the loader:
```
%USERPROFILE%\AppData\Local\Nodejs\VfZUSQi6oerKau.js   (persistence/launcher)
%USERPROFILE%\AppData\Local\Nodejs\sysuu2etiprun.js    (main bot)
reset.ps1                                              (PowerShell loader)
```
Hashes in [`iocs/host-iocs.txt`](iocs/host-iocs.txt) · Rule `sigma/tsundere_loader_chain.yml` · YARA `yara/muddywater.yar`

**2b. Host-fingerprinting burst** — `node.exe` spawning `systeminfo / whoami / ipconfig / tasklist / net / nltest / wmic` in quick succession (the bot's `execSync` recon). Rule `sigma/node_recon_execsync.yml`

**2c. Persistence Run key** — `HKCU\…\CurrentVersion\Run` value pointing at `node` or a `.js`. Rule `sigma/tsundere_persistence.yml`

**2d. Other-framework persistence** — a FortiGate admin named **`FortiSetup`** (super_admin), a Neo-reGeorg ASPX webshell (e.g. `nfud.aspx`), or KeyC2 traffic on **UDP/1269**. See [`02-c2-frameworks.md`](02-c2-frameworks.md), [`03-initial-access-persistence-exfil.md`](03-initial-access-persistence-exfil.md).

---

## Tier 3 — Were you a target? (initial-access signals)

MuddyWater's entry points (patch + hunt these):
- Exploitation attempts against **Ivanti EPMM (CVE-2026-1281)**, **BeyondTrust (CVE-2026-1731)**, **Fortinet FortiOS (CVE-2024-55591 / -23113 / 2022-42475)**, **SolarWinds N-central (CVE-2025-9316)**.
- **OWA / SMTP password spraying** (anomalous auth-failure bursts across many accounts from one source).
- A **new local FortiGate admin** appearing in config (`FortiSetup`).

Full list and detections: [`03-initial-access-persistence-exfil.md`](03-initial-access-persistence-exfil.md).

---

## Response

1. **Isolate** the host (network-contain; preserve memory — don't power off).
2. **Capture** the `node.exe` command line, the `.js` from `AppData\Local\Nodejs\`, and any `package.json` (deps `ws` + `ethers` = Tsundere).
3. **Block egress** to the C2 set **and** the public Ethereum RPC endpoints (the RPC block breaks dead-drop resolution).
4. **Hunt laterally** — run the Tier-0 chain and Tier-2 recon burst across every host.
5. **Pull persistence** — remove the Run key / FortiSetup account / webshell, then re-scan (the loader re-establishes).
6. **Check exfil** — look for outbound to Wasabi S3, put.io, `:10443` Flask, or the EC2 host (Tier-1 list).
7. **Report** the C2 IPs and contracts to your sharing community / ThreatFox.

---

## Tuning (cut the false positives)

- **`:3001`** is a common dev port (Next.js/React dev servers, ntopng, uptime-kuma) — but those are loopback/internal. Alert only on **external** `:3001` from `node.exe`.
- **Public Ethereum RPC** is benign from wallets/web3 dev tools. It is suspicious only from a **server-side `node.exe`** and only when **paired** with the `:3001` connect. Correlate before escalating.
- Treat **recycled** IPs as low confidence — confirm the host is still actor-controlled before blocking near production ranges.
