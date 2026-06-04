# MuddyWater Detection Pack — Tsundere / Operation Olalampo

**Author:** Yaakov Wilson · **Updated:** 2026-06-04 · **TLP:CLEAR (for defenders)**

A SOC-ready detection kit for the Iranian APT **MuddyWater** (MOIS; also *Static Kitten, Mango Sandstorm, Earth Vetala, Seedworm, TA450*). It covers the full intrusion chain seen in *Operation Olalampo* — initial access, four C2 frameworks (KeyC2, PersianC2, ArenaC2, and the **Tsundere** EtherHiding bot), persistence, and exfiltration — and gives you copy-paste **Sigma, Suricata, YARA, KQL and SPL** to answer one question: **is this actor in my network right now?**

**If you read nothing else → [`TRIAGE.md`](TRIAGE.md).** It is the 5-minute "am I being hit" checklist.

---

# 🆕 NEW — first published here (not in any prior public report)

> Everything in this box was **identified independently and is not present** in the public MuddyWater reporting (Ctrl-Alt-Intel, Group-IB *Olalampo*, ESET *Snakes by the riverbank*, Huntress, Securelist). Prior reporting documented **one** dead-drop contract and **two** C2 IPs. The work below extends that to a **7-contract / 8-IP campaign map plus two new tradecraft findings.** Released here first.

### 1. The EtherHiding C2 family is far larger than reported — 7 resolver contracts → 8 C2 IPs
Prior reporting: a single contract resolving to `185.236.25.119` / `193.17.183.126`. **Actual:** seven identical-bytecode resolver contracts, each pointing at its own C2 host, deployed in three waves **May → Aug → Dec 2025**. Full map in [`iocs/onchain-iocs.txt`](iocs/onchain-iocs.txt) and [`01-tsundere-etherhiding.md`](01-tsundere-etherhiding.md).

### 2. Second live C2 host — `45.153.34.146` — running C2-listener-only
A previously-unreported **live** Windows-Server-2022 C2 on **PFCLOUD / VMHeaven.io (AS51396, NL)** — a *new bulletproof network*. Unlike the known panel host, it exposes **no web panel**, only the `:3001` WebSocket C2. Stealthier host profile; details in [`01-tsundere-etherhiding.md`](01-tsundere-etherhiding.md).

### 3. Tradecraft pivot — `85.90.197.26` repurposed from C2 to FRP relay
An August-2025 Tsundere C2 is now running **`frps 0.65.0`** as a tunneling relay (T1090.002). Signals a move toward proxy/relay infrastructure. Cert + detection in [`iocs/network-iocs.txt`](iocs/network-iocs.txt).

### 4. Operator discipline: no byte-level artifact reuse
Build IDs, TLS/RDP certs, and contracts are **unique per host**. Static-fingerprint pivots return exactly one host each — so **hunt the on-chain contract family and the `:3001` behavior**, not the web artifacts. This is why the panel fingerprints below are scoped to a single host.

---

## The one signature that matters most

> **A server-side `node.exe` calls a public Ethereum RPC (`eth_call`), then opens a cleartext WebSocket to `ws://<ip>:3001`.**

Near-zero false positive. If you see that chain, treat the host as compromised. Rules: [`detections/sigma/`](detections/sigma) + [`detections/suricata/muddywater.rules`](detections/suricata/muddywater.rules).

---

## Repository map

```
muddywater-detection/
├── README.md                          ← you are here
├── TRIAGE.md                          ← "am I being attacked right now?" (start here)
├── 01-tsundere-etherhiding.md         ← the marquee technique + the new campaign map
├── 02-c2-frameworks.md                ← KeyC2 / PersianC2 / ArenaC2 detection
├── 03-initial-access-persistence-exfil.md  ← CVEs, FortiSetup, webshell, exfil channels
├── detections/
│   ├── sigma/        (10 endpoint/host rules)
│   ├── suricata/     (network: WS C2, eth_call, KeyC2 UDP, ArenaReport, IP set)
│   ├── yara/         (Tsundere bot, reset.ps1 loader, ArenaReport decoy)
│   └── hunting-queries.md   (Microsoft Defender KQL + Splunk SPL)
├── iocs/
│   ├── ips.csv · network-iocs.txt · host-iocs.txt · onchain-iocs.txt · domains.txt
└── reference/
    └── mitre-attack.md      (full ATT&CK mapping, chain-wide)
```

## How to deploy it (in order)

1. **Block + hunt the IP set** — [`iocs/ips.csv`](iocs/ips.csv) to firewall/EDR; search 12 months of egress logs for any contact.
2. **Network rules** — load [`detections/suricata/muddywater.rules`](detections/suricata/muddywater.rules); they catch the dead-drop lookup, `:3001` WebSocket, KeyC2 UDP, and the ArenaReport decoy.
3. **Endpoint rules** — load [`detections/sigma/`](detections/sigma); they catch the `node.exe` chain, recon burst, persistence, webshell, and FortiSetup account creation.
4. **Hunt historically** — run the [KQL/SPL queries](detections/hunting-queries.md) across your retention window.
5. **Patch the entry points** — the CVEs in [`03-initial-access-persistence-exfil.md`](03-initial-access-persistence-exfil.md) are how they get in.

---

## Background (previously disclosed — not original to this repo)

The foundation comes from public reporting and is included only for context:

- **Ctrl-Alt-Intel**, *MuddyWater Exposed* (2026-03-04) — the compromised-VPS analysis: KeyC2/PersianC2/ArenaC2, the Tsundere loader chain, the primary dead-drop contract, the initial-access CVEs, the exfil channels.
- **Group-IB**, *Operation Olalampo* — the campaign name and core C2 (`162.0.230.185`).
- **ESET**, *MuddyWater: Snakes by the riverbank* (Dec 2025) — `194.11.246.101` as MuddyWater C&C.
- **Securelist (Kaspersky)** — the original *Tsundere Node.js botnet / Ethereum* writeup.
- **Huntress**, *Clearing the Water* — in-the-wild kill-chain.

## Attribution & confidence

Assessed as **MuddyWater / Iranian MOIS** (consistent with the public reporting above) — **high confidence**, on victimology, Persian-language artifacts, and infrastructure overlap. Confidence that the **new** contracts/hosts belong to the **same operator: high** — identical resolver bytecode, a shared `StringChanged` event topic, and a uniform one-contract-per-C2 deployment pattern.

## Caveats

- IOCs dated **2026-06-04**. Hosts marked *dormant* / *recycled* in the IOC files must be **validated before blocking** — some IPs have been reassigned to unrelated tenants.
- Everything here is **defensive**. Nothing in this repo connects to actor infrastructure.
- Pair every IP block with the **behavioral** detections — MuddyWater rotates infrastructure but reuses tradecraft.
