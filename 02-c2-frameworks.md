# 02 — The other three C2 frameworks: KeyC2, PersianC2, ArenaC2

MuddyWater runs **four** custom C2s in parallel. Tsundere ([`01`](01-tsundere-etherhiding.md)) is the blockchain one; the other three are conventional and each has a clean detection signature. All were recovered from the compromised operator VPS in public reporting.

---

## KeyC2 — Python, UDP, port 1269

**What it is.** A Python C2 controlling Windows victims over a **custom binary protocol on UDP/1269** (MITRE **T1095**, **T1571**). On first beacon the client sends host info (computer name, domain, Windows version, username); the server stores it in SQLite and assigns a numeric ID.

**Capabilities.** Remote command exec (`cmd` / `cmdexec` streaming), file download/upload, and **C2 migration** (redirect a client to a new IP without losing it).

**Detect it:**
- **Any UDP/1269 egress** to an external host is the signature — it is not a standard service port. Suricata sid 9000010.
- On the host: a process speaking raw UDP/1269, paired with the recon beacon (computer name + domain + username) leaving the network.
- Hunt: NetFlow for `dst_port==1269 && proto==UDP` to external IPs.

---

## PersianC2 — HTTP polling, operator dashboard

**What it is.** Named for Persian/Farsi strings in its source. Implants **beacon over HTTP** on a configurable sleep interval and pick up queued commands via **JSON API endpoints** (T1071.001). Operator dashboard supports command exec, file upload with progress, per-client sleep tuning, a **staging** mechanism (takes a template `calc.exe`, appends a SHA-256 derived from victim username+computername, drops it), and a client-removal `exit!!` command.

**Detect it:**
- Regular-interval HTTP POST beacons to a JSON API on a bare IP with no legitimate application context.
- The staging artifact: a `calc.exe`-derived binary with an appended hash blob written to disk.
- Hunt for beacon periodicity (low-variance callback intervals) to non-CDN IPs.

---

## ArenaC2 — FastAPI/uvicorn, AES-256-CBC, "ArenaReport" decoy

**What it is.** HTTP POST C2 on a **FastAPI/uvicorn** server, all traffic **AES-256-CBC** with hardcoded keys (T1573.001). Visited in a browser it serves a **decoy news site called "ArenaReport"** (multilingual EN/FR/DE, animated background) to look benign to scanners.

**Endpoints (high-value network IOCs):**

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | Decoy "ArenaReport" landing page |
| `/redirect` | POST | Stager — delivers implant to new victims |
| `/sort` | POST | Registration — implant check-in + session/auth token |
| `/deliver` | POST | Tasking — implant polls for commands |
| `/deliver/0`–`/deliver/6` | POST | Result/streaming channels; `/deliver/6` delivers `ConsoleApplicationen.exe` |

**Detect it:**
- **HTTP responses whose body/title is "ArenaReport"** on a bare IP or odd host = decoy C2. Suricata sid 9000011, YARA `ArenaReport_decoy`.
- The endpoint set `/sort` + `/deliver` + `/redirect` together on one host is highly specific.
- An `uvicorn` server header on a host serving "ArenaReport".

---

## Proxy / tunneling (all four chain into this)

After foothold, operators pivot with:
- **Neo-reGeorg** ASPX webshell (e.g. `nfud.aspx` under `/aspnet_client/...`) for SOCKS over HTTP (T1505.003).
- **resocks** / **revsocks** SOCKS listeners (often `--on 0.0.0.0:443`, `-socks 0.0.0.0:1080`, `-ws` WebSocket mode) (T1090.002).
- **NEW:** an ex-Tsundere C2 (`85.90.197.26`) now running **`frps 0.65.0`** (Fast Reverse Proxy) — watch for FRP control traffic to it (Suricata sid 9000005).

**Detect tunneling:**
- New ASPX files in web-server directories you didn't author (especially under `aspnet_client`).
- SOCKS listeners on `:1080`/`:443` on servers; FRP/`frps` banners on egress.

---

## Quick reference — port/protocol signatures

| Framework | Transport | Port | Decoy / tell |
|---|---|---|---|
| Tsundere | WebSocket (cleartext) | **3001** | Ethereum `getString` lookup first |
| KeyC2 | UDP custom binary | **1269** | host-info beacon |
| PersianC2 | HTTP polling | (varies) | JSON API, periodic beacon, `calc.exe` staging |
| ArenaC2 | HTTP POST, AES-256-CBC | (varies) | **"ArenaReport"** decoy, `/sort` `/deliver` endpoints |
| FRP relay (new) | frp | **8080** | `frps 0.65.0` self-signed cert |
