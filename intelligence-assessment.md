# Tsundere / MuddyWater — Intelligence Assessment

**PRIVATE — personal working copy. Not for distribution.**
**Date:** 2026-06-04 · **Analyst:** Yaakov Wilson · **Confidence scale:** ICD-203

> Scope note. This document records **what** the campaign infrastructure is and **why it matters**. It deliberately omits collection methodology. The only proof-of-concept included is for the **EtherHiding dead-drop mechanism that was already publicly disclosed** — to demonstrate the foundation the rest of the assessment extends. New findings are stated as intelligence, without method.

---

## 1. Key judgments

- **KJ-1.** MuddyWater (Iranian MOIS) operates an **active, sustained Tsundere EtherHiding campaign** whose C2 infrastructure is **substantially larger than publicly reported** — **seven** dead-drop resolver contracts pointing to **eight** C2 hosts, versus the one contract / two IPs in prior reporting. *Confidence: high.*
- **KJ-2.** The seven contracts and their hosts are **one operator's**, deployed in three waves (**May → Aug → Dec 2025**). *Confidence: high* (identical resolver bytecode, shared `StringChanged` event topic, uniform one-contract-per-C2 pattern).
- **KJ-3.** **Two hosts are currently live:** `185.236.25.119` (C2 + exposed panel) and `45.153.34.146` (C2-listener-only). A third former C2, `85.90.197.26`, has been **repurposed as an FRP relay**. *Confidence: high.*
- **KJ-4.** The operator practices **strict per-host artifact hygiene** — no reused build IDs, certs, or contracts. *Confidence: high.* This shapes detection: the **on-chain contract family and the `:3001` cleartext-WebSocket behavior** are the only durable, linkable signals.
- **KJ-5.** Tsundere is **one of four parallel C2 frameworks** (with KeyC2, PersianC2, ArenaC2). Whether the Tsundere kit is **MOIS-exclusive or shared/commodity** is **unresolved.** *Confidence: low.*

---

## 2. Attribution

| Judgment | Basis | Confidence |
|---|---|---|
| Activity is MuddyWater / Iranian MOIS | Public reporting convergence (Ctrl-Alt-Intel, Group-IB Olalampo, ESET, Huntress); Persian-language artifacts; victimology | **High** |
| The new contracts/hosts are the same operator | Identical resolver bytecode + shared event topic + one-contract-per-C2 deployment pattern | **High** |
| Tsundere is bespoke MOIS tooling (vs shared kit) | No distinguishing evidence either way | **Low — open** |

Aliases: Static Kitten, Mango Sandstorm, Earth Vetala, Seedworm, TA450, TEMP.Zagros. Victimology spans Israel, Jordan, Egypt (EgyptAir), UAE, Portugal, US, and the Iranian marketplace BaSalam — consistent with MOIS collection priorities including domestic surveillance.

---

## 3. The dead-drop mechanism (previously disclosed) + proof of concept

**Disclosed mechanism.** The Tsundere bot resolves its C2 by calling `getString(address)` on an Ethereum contract via a public RPC node; the returned string is a `ws://<ip>:3001` URL. The operator updates C2 with `setString(string)`. The resolver is disguised as an ERC-20 token; each write emits a `StringChanged` event.

**Proof of concept — resolving the publicly-disclosed primary contract.** Validates the disclosed technique using only public, passive blockchain reads. Does **not** contact any C2. Script: [`poc/resolve_deaddrop.py`](poc/resolve_deaddrop.py).

```
Contract (disclosed) : 0x2B77671cfEE4907776a95abbb9681eee598c102E
Query arg (disclosed): 0x002E9Eb388CBd72bad2e1409306af719D0DB15e4
getString selector   : 0x7d434425
Expected resolution  : ws://185.236.25.119:3001
```

Running it performs one `eth_call` against a public node and ABI-decodes the returned string to the live C2. That confirms the mechanism and anchors everything below.

> **OPSEC boundary:** the PoC resolves the dead-drop only. It reads a public ledger; it never connects to a resolved C2. Do not connect to operator infrastructure from analyst systems.

---

## 4. Infrastructure

### 4.1 Resolver contract family (Ethereum mainnet)

All share `StringChanged` topic `0x3ca6280dac32fee85e9d3d81188d59eed7e4966e5b3df13a910924cf6ade2d47`; ERC-20 disguise; `getString` `0x7d434425` / `setString` `0x7fcaf666`; solc v0.8.30.

| Contract | C2 | Query-arg | Wave |
|---|---|---|---|
| `0x2B77671cfEE4907776a95abbb9681eee598c102E` *(disclosed)* | `ws://185.236.25.119:3001` | `0x002E9Eb3…` | Dec 2025 |
| `0x1EFabA28…274c4` | `ws://85.90.197.26:3001` | `0xb529d883…` | Aug 2025 |
| `0x242dD78E…570c7` | `ws://45.153.34.146:3001` | `0x99f6DeB2…` | May 2025 |
| `0x2D5B0827…082d0` | `ws://45.140.17.123:3001` + `ws://77.93.155.167:3001` | `0x998157D6…` | Aug 2025 |
| `0x376Ae407…7D21b` | `ws://45.140.17.123:3001` (ws+wss) | `0x7d7D4260…` | Aug 2025 |
| `0xD45dDb99…9857E` | `ws://104.219.234.251:3001` | `0x1faE6f5D…` | Aug 2025 |
| `0xE5104E46…4F82f` | `ws://67.220.74.132:3001` | `0xA7352Ae7…` | Aug 2025 |

*Sibling addresses/args held truncated. Full values recoverable by enumerating the StringChanged topic — one query-arg per contract.*

### 4.2 Hosts

| IP | Hosting (ASN) | Geo | Status | Note |
|---|---|---|---|---|
| `185.236.25.119` | ZhouyiSat/JaJoJoo, AS400992 | Madrid | **LIVE** | C2 **+ exposed panel** |
| `45.153.34.146` | PFCLOUD/VMHeaven.io, AS51396 | NL | **LIVE** | **C2-listener only** |
| `85.90.197.26` | ROUTE95/GREEN FLOID, AS8254 | GR | **LIVE** | **FRP relay** (ex-C2) |
| `45.140.17.123` | Scalaxy, AS58061 | NL | Dormant | — |
| `77.93.155.167` | Database Mart, AS401479 | US | Dormant | — |
| `104.219.234.251` | DataWagon, AS27176 | US | Recycled | reassigned; historical |
| `67.220.74.132` | GTHost, AS63023 | US | Recycled | reassigned; historical |

Three distinct bulletproof/abuse-tolerant clusters now in play (AS400992, AS51396, AS8254) plus the dormant/recycled spread across NL/US providers.

---

## 5. The two live hosts

**`185.236.25.119` — exposed node.** Windows Server 2022 (build 10.0.20348), hostname `WIN-8FIH4EGN4AL` (default). Runs the Next.js **"Tsundere Netto"** operator panel on `:80`/`:3000` (nginx/1.27.4) **and** the `:3001` C2. Login endpoint `POST /api/auth/login` → `{"error":"User not found.","code":20003}`. Ports first seen ~Dec 7–8 2025. **`:443` is dead** (accepts TCP, sends nothing, FINs) — the real channel is cleartext on `:80`/`:3001`.

**`45.153.34.146` — quiet node (NEW).** Same Windows Server 2022 build and bulletproof posture, but on **PFCLOUD/VMHeaven.io** — a cluster absent from prior reporting. **No web panel** — only the `:3001` listener plus Windows management ports. SMB host `VM8514`; WinRM `CN=Cloudbase-Init WinRM`; RDP cert reprovisioned 2026-03-23 (actively maintained). Tighter tradecraft than `.119`: C2 without a public admin UI.

---

## 6. Tradecraft observations

1. **One contract per C2.** Fresh resolver deployed per host rather than value rotation — which is why the primary contract has never changed since Dec 2025, including 3+ months post-disclosure.
2. **No byte-level artifact reuse.** Build IDs, certs, contracts unique per host; static-fingerprint pivots return single hosts. The on-chain family is the only linkable axis.
3. **Panel-exposed vs C2-only hosts.** `.119` exposes the admin panel; `.146` does not. Operational maturity increased across the campaign.
4. **FRP repurposing.** An Aug-2025 C2 now runs `frps 0.65.0` — a shift toward proxy/relay infrastructure; old boxes recycled rather than discarded.
5. **Sustained cadence.** May → Aug → Dec 2025, maintained into 2026. Not a one-off.
6. **Parallel frameworks.** Tsundere runs alongside KeyC2 (UDP/1269), PersianC2 (HTTP), and ArenaC2 (AES-256-CBC, "ArenaReport" decoy) — a mature, redundant C2 portfolio.

---

## 7. Open question — Tsundere exclusivity

A content sweep for the campaign string surfaced an **unrelated Chinese-language AI-chatbot demo** (`47.236.79.148:3001`) that merely contained the word "tsundere" (傲娇) as a chatbot persona option. **False positive — not actor infrastructure** — recorded here only so it is not re-investigated. It does **not** indicate a Chinese-actor link. Whether the Tsundere kit is MOIS-exclusive or shared remains **low-confidence/open**; nothing in the current data set settles it.

---

## 8. Implant & framework capabilities (previously disclosed)

- **Tsundere** (Node.js): WebSocket RAT, EtherHiding C2 (§3), AES-CBC traffic, `execSync` fingerprinting, `new Function()` RCE. Chain: `reset.ps1` → `VfZUSQi6oerKau.js` (Run-key persistence) → `sysuu2etiprun.js` (bot). Deps `ws` + `ethers`.
- **KeyC2** (Python/UDP 1269): cmd exec, file up/down, C2 migration.
- **PersianC2** (HTTP polling): dashboard, queued tasking, per-client sleep, calc.exe staging.
- **ArenaC2** (FastAPI/uvicorn, AES-256-CBC): "ArenaReport" decoy; `/sort` `/deliver` `/redirect` endpoints.
- **Initial access:** Fortinet/Ivanti/BeyondTrust/N-central CVEs + novel SQLi + OWA/SMTP spraying; modified watchTowr PoC creating FortiGate `FortiSetup` super-admin (embeds `194.11.246.101`).
- **Exfil:** Flask `:10443` `/success`, AWS EC2 `18.223.24.218`, Wasabi S3 + put.io via rclone.

---

## 9. Significance

- **Defensive:** the campaign-wide signature (`node.exe` → Ethereum RPC → `ws://:3001`) is near-zero-FP and survives infrastructure rotation; the on-chain `StringChanged` topic surfaces **future** C2 before scanners. Both are now armed in the detection pack.
- **Strategic:** EtherHiding makes C2 takedown-resistant — no domain or host to seize, only an immutable ledger entry the operator can rewrite. The expansion to seven contracts shows MuddyWater is **investing in** this technique, not piloting it.
- **For MSPs/verticals at risk:** N-central exploitation (CVE-2025-9316) plus targeting of healthcare/immigration/aviation/government means this is a direct risk to managed-service and those-sector environments.

---

## 10. IOC appendix
On-chain: 7 contracts (§4.1), event topic `0x3ca6280d…`, selectors `0x7d434425`/`0x7fcaf666`.
Network: 8 C2/relay IPs (§4.2); `ws://<ip>:3001`; FRP relay `85.90.197.26:8080` (cert SHA256 `f538155177d9321665a29920933f124ac9edda4e54e6c5002546f917c44848eb`).
Panel (`.119` only): `Tsundere Netto`; build-ID `G072H3a1MQpdtoq3Hnw9V`; body SHA256 `41f7e3a8216814801493b07b50cbd54ac2dae2af8a91f6042175490ee1f3877c`; ETag `uscnqjhspj5il`.
Host hashes: `7ab597ff…` (reset.ps1), `c8589ca9…` (VfZUSQi6oerKau.js), `bedb882c…` (sysuu2etiprun.js).
Other: KeyC2 UDP/1269; ArenaC2 "ArenaReport"; exfil `/success` `:10443`; EC2 `18.223.24.218`.
MITRE: T1190, T1136.001, T1547.001, T1505.003, T1102.001, T1071.001, T1095, T1571, T1573.001, T1090.002, T1059.001/.003/.007, T1041/T1567/T1048.
