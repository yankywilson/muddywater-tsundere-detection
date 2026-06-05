# MITRE ATT&CK — MuddyWater (Operation Olalampo / Tsundere)

Chain-wide mapping. Techniques marked **(detect)** have a rule in this repo.

| Tactic | Technique | ID | Where it shows up | Detection |
|---|---|---|---|---|
| Reconnaissance | Active Scanning: Vuln Scanning | T1595.002 | Nuclei mass-scan for CVEs | — |
| Reconnaissance | Active Scanning: Wordlist | T1595.003 | ffuf dir brute-force | — |
| Reconnaissance | Gather Victim Network Info: DNS | T1590.002 | subfinder/Sudomy/OneForAll | — |
| Resource Dev | Acquire Infra: VPS | T1583.003 | bulletproof VPS (AS400992/AS51396) | iocs |
| Resource Dev | Develop Capabilities: Malware | T1587.001 | KeyC2, PersianC2, ArenaC2, Tsundere | — |
| Resource Dev | Obtain Capabilities: Tool/Exploit | T1588.002/.005 | Neo-reGeorg, resocks, revsocks, patator, public PoCs | — |
| Initial Access | Exploit Public-Facing App | T1190 | Fortinet/Ivanti/BeyondTrust/N-central/SQLi | **(detect)** fortisetup |
| Initial Access | Brute Force: Password Spraying | T1110.003 | OWA spraying (owa.py) | hunt auth logs |
| Initial Access | Brute Force: Password Guessing | T1110.001 | SMTP brute (patator) | hunt auth logs |
| Execution | PowerShell | T1059.001 | reset.ps1 loader; WebClient exfil | **(detect)** loader, exfil |
| Execution | JavaScript | T1059.007 | Tsundere Node.js bot | **(detect)** loader, recon |
| Execution | Windows Command Shell | T1059.003 | KeyC2 cmd/cmdexec | **(detect)** recon |
| Persistence | Registry Run Keys | T1547.001 | Tsundere VfZUSQi6oerKau.js | **(detect)** persistence |
| Persistence | Create Account: Local | T1136.001 | FortiGate FortiSetup admin | **(detect)** fortisetup |
| Persistence | Server Software Component: Web Shell | T1505.003 | Neo-reGeorg ASPX | **(detect)** webshell |
| Defense Evasion | Obfuscated Files/Info | T1027 | obfuscated Node.js payloads | YARA |
| Defense Evasion | Deobfuscate/Decode | T1140 | reset.ps1 AES-CBC blob decrypt | — |
| Discovery | System Information Discovery | T1082 | execSync recon; C2 check-in | **(detect)** recon |
| Command & Control | Web Protocols | T1071.001 | PersianC2 HTTP; Tsundere WebSocket; ArenaC2 | **(detect)** ws3001, arenac2 |
| Command & Control | Non-Application Layer Protocol | T1095 | KeyC2 UDP | **(detect)** keyc2 |
| Command & Control | Dead Drop Resolver | T1102.001 | Ethereum getString() | **(detect)** etherhiding |
| Command & Control | Non-Standard Port | T1571 | UDP/1269; tcp/3001 | **(detect)** keyc2, ws3001 |
| Command & Control | Encrypted Channel: Symmetric | T1573.001 | ArenaC2 + Tsundere AES-CBC | — |
| Command & Control | Proxy: External Proxy | T1090.002 | resocks/revsocks; FRP relay (new) | **(detect)** suricata frp |
| Exfiltration | Over C2 Channel | T1041 | KeyC2/PersianC2 file pull | — |
| Exfiltration | Over Web Service | T1567 | Wasabi S3 / put.io via rclone | **(detect)** exfil |
| Exfiltration | Over Alternative Protocol | T1048 | Flask :10443 / EC2 /success | **(detect)** exfil, suricata 9000012 |
| Collection | Data from Local System | T1005 | share enumeration + upload | hunt |

**Reading tip for analysts:** single-technique overlap is meaningless for attribution; what matters is the *chain*. The combination **T1190 → T1547.001/T1136.001 → T1102.001 (Ethereum) → T1071.001 (ws:3001) → T1048 (/success)** is the MuddyWater fingerprint.
