# 01 — Tsundere & EtherHiding: how the C2 is hidden, and the full campaign map

This is MuddyWater's most distinctive technique and the highest-fidelity thing you can detect. It also contains the **new** infrastructure this repo publishes first.

---

## How it works (the chain on a victim)

1. **Loader.** `reset.ps1` (PowerShell) downloads a private Node.js runtime to `%USERPROFILE%\AppData\Local\Nodejs\`, then AES-CBC/PKCS7-decrypts two scripts to that folder and writes a `package.json` whose dependencies are **`ws`** (WebSocket) and **`ethers`** (Ethereum client).
2. **Launcher / persistence.** `VfZUSQi6oerKau.js` sets a **Run key** for persistence and launches the bot.
3. **Bot.** `sysuu2etiprun.js` is the RAT. On start it:
   - calls **`getString(address)`** (selector `0x7d434425`) on an Ethereum contract via a public RPC node — this is the **dead-drop resolver** (MITRE **T1102.001**);
   - decodes the returned string, which is a **`ws://<ip>:3001`** URL;
   - opens a **cleartext WebSocket** to that host (T1071.001) and runs commands, with traffic **AES-CBC** encrypted (T1573.001);
   - fingerprints the host via `execSync` (`systeminfo`, `whoami`, `ipconfig`, `tasklist`, …) and supports dynamic code execution via `new Function()`.

**Why it's powerful for the operator:** the C2 address lives on a public blockchain. To rotate C2, they just write a new string on-chain — no domain, no fast-flux, nothing for a takedown to seize. **Why it's powerful for you:** the resolution + `:3001` cleartext WebSocket is a behavior almost nothing else does.

### The on-chain resolver, in detail
- Each resolver is **disguised as an ERC-20 token** with two extra methods bolted on: `getString(address)` (`0x7d434425`, bot reads C2) and `setString(string)` (`0x7fcaf666`, operator writes C2).
- Every write emits a **`StringChanged`** event, topic `0x3ca6280dac32fee85e9d3d81188d59eed7e4966e5b3df13a910924cf6ade2d47`. **This topic is the single best campaign-wide on-chain IOC** — it ties the whole contract family together.
- Compiler: **solc v0.8.30**. Reads are free and passive (anyone can query the public chain); the operator never sees them.

---

## The campaign map (NEW — first published here)

Prior public reporting documented **one** contract resolving to two IPs. The actual deployment is a **family of seven identical-bytecode resolver contracts**, each with **one unique query-argument address** and pointing at its **own** C2 host. The operator stands up a **fresh contract per host** rather than rotating a value — which is why the primary contract has never changed since December 2025.

| Resolver contract | Resolves to (C2) | Query-arg (account) | Wave |
|---|---|---|---|
| `0x2B77671cfEE4907776a95abbb9681eee598c102E` *(disclosed)* | `ws://185.236.25.119:3001` | `0x002E9Eb388CBd72bad2e1409306af719D0DB15e4` | Dec 2025 |
| `0x1EFabA28…274c4` | `ws://85.90.197.26:3001` | `0xb529d883…` | Aug 2025 |
| `0x242dD78E…570c7` | `ws://45.153.34.146:3001` | `0x99f6DeB2…` | May 2025 |
| `0x2D5B0827…082d0` | `ws://45.140.17.123:3001` + `ws://77.93.155.167:3001` | `0x998157D6…` | Aug 2025 |
| `0x376Ae407…7D21b` | `ws://45.140.17.123:3001` (ws **and** wss) | `0x7d7D4260…` | Aug 2025 |
| `0xD45dDb99…9857E` | `ws://104.219.234.251:3001` | `0x1faE6f5D…` | Aug 2025 |
| `0xE5104E46…4F82f` | `ws://67.220.74.132:3001` | `0xA7352Ae7…` | Aug 2025 |

> Sibling addresses/args are held truncated. To recover full values, enumerate logs for the `StringChanged` topic above — each contract carries exactly one query-arg.

---

## The two live hosts (NEW detail)

### `185.236.25.119` — the exposed node
- **Windows Server 2022** (build 10.0.20348), hostname `WIN-8FIH4EGN4AL` (default workgroup name — throwaway).
- Hosting: **ZhouyiSat / JaJoJoo LLC (AS400992)**, bulletproof, Madrid geo, prefix `185.236.25.0/24`.
- Exposes the **operator web panel** — a Next.js app titled **"Tsundere Netto"** on `:80` and `:3000` (nginx/1.27.4) — *and* the `:3001` C2.
- Operator login endpoint: `POST /api/auth/login` → on bad creds returns JSON `{"error":"User not found.","code":20003}`. That error schema is a panel fingerprint.
- Ports first observed ~**Dec 7–8 2025**; RDP cert `not_before` 2026-01-03.
- **`:443` is dead** — it accepts TCP, sends zero bytes, and FINs. The malware's real channel is **cleartext** on `:80`/`:3001`, not TLS. (Detection implication: don't expect a TLS C2 cert; watch for the *cleartext fallback*.)

### `45.153.34.146` — the quiet node (NEW)
- Same **Windows Server 2022** build and bulletproof posture, but on a **different provider: PFCLOUD / VMHeaven.io (AS51396, NL)** — a hosting cluster not in any prior report.
- **No web panel exposed** — only the `:3001` WebSocket C2 plus Windows management ports (135/139/445/3389/5985/5986/47001). SMB host `VM8514`; WinRM cert `CN=Cloudbase-Init WinRM` (cloud-image provisioned); RDP cert reprovisioned **2026-03-23** (actively maintained).
- **Tradecraft read:** the operator runs the C2 listener *without* publishing the admin UI — tighter than `.119`. Operational maturity increased over the campaign.

---

## Panel fingerprints — `185.236.25.119` ONLY

These are **per-deployment** artifacts (the operator does not reuse them — see finding #4 on the front page). Useful to confirm `.119`, but **absence does not clear a host**, and the newer node does not carry them.

| Artifact | Value |
|---|---|
| HTTP title | `Tsundere Netto` |
| Next.js build-ID | `G072H3a1MQpdtoq3Hnw9V` |
| HTTP body SHA256 | `41f7e3a8216814801493b07b50cbd54ac2dae2af8a91f6042175490ee1f3877c` |
| ETag | `uscnqjhspj5il` |
| favicon hash | `0b3bf435` |
| RDP cert SHA256 | `f4f59913d8cc4c54272f37d1718ab01fdba37711cde7ccee47350019dbedb4ec` |
| JS chunks | `9c23f44fff36548a.js` · `cbd55ab9639e1e66.js` · `6740f161f60c6ab5.js` |
| Auth error schema | `{"error":"User not found.","code":20003}` |

---

## What to detect (summary)

| Signal | Fidelity | Rule |
|---|---|---|
| `node.exe` → public Ethereum RPC, then `ws://<ip>:3001` | **decisive** | sigma `node_etherhiding_rpc` + `node_websocket_3001`; suricata 9000001/9000002 |
| `eth_call` body carrying a known contract address | high | suricata 9000002/9000004 |
| Cleartext WebSocket upgrade to external `:3001` | high | suricata 9000001 |
| Tsundere loader / `.js` from `AppData\Local\Nodejs\` | high | sigma `tsundere_loader_chain`; YARA |
| Contact with a contract/IP from the map | high | iocs + suricata 9000003 |
| `StringChanged` topic seen in your own chain monitoring | high (if you watch chain) | iocs/onchain |
