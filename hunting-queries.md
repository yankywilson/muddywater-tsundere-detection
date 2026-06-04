# Hunting Queries — Microsoft Defender (KQL) & Splunk (SPL)

Copy-paste hunting queries for the highest-value MuddyWater behaviors. Tune table/field names and time windows to your environment.

---

## Microsoft Defender for Endpoint — KQL

### H1 — The decisive chain: node.exe → Ethereum RPC → :3001 (correlated)
```kql
let rpc = dynamic(["eth.llamarpc.com","mainnet.gateway.tenderly.co","rpc.flashbots.net",
  "rpc.mevblocker.io","eth-mainnet.public.blastapi.io","ethereum-rpc.publicnode.com",
  "rpc.payload.de","mainnet.eth.cloud.ava.do","eth.drpc.org","eth.merkle.io"]);
let lookups = DeviceNetworkEvents
  | where InitiatingProcessFileName =~ "node.exe"
  | where RemoteUrl has_any (rpc) or RemoteUrl has_any (rpc)
  | project DeviceId, LookupTime=Timestamp, InitiatingProcessId;
let ws = DeviceNetworkEvents
  | where InitiatingProcessFileName =~ "node.exe" and RemotePort == 3001
  | where RemoteIPType == "Public"
  | project DeviceId, WsTime=Timestamp, RemoteIP, InitiatingProcessId;
lookups | join kind=inner ws on DeviceId, InitiatingProcessId
  | where WsTime between (LookupTime .. (LookupTime + 5m))
  | project DeviceId, LookupTime, WsTime, RemoteIP
```

### H2 — node.exe to external :3001 (broad)
```kql
DeviceNetworkEvents
| where InitiatingProcessFileName =~ "node.exe" and RemotePort == 3001 and RemoteIPType == "Public"
| project Timestamp, DeviceName, RemoteIP, InitiatingProcessCommandLine
```

### H3 — Known C2 / relay / exfil IP contact
```kql
let ips = dynamic(["185.236.25.119","45.153.34.146","85.90.197.26","45.140.17.123",
  "77.93.155.167","104.219.234.251","67.220.74.132","193.17.183.126","162.0.230.185",
  "157.20.182.49","18.223.24.218","194.11.246.101"]);
DeviceNetworkEvents | where RemoteIP in (ips)
| project Timestamp, DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName
```

### H4 — Tsundere loader chain / launch from user-writable path
```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("wscript.exe","cscript.exe","powershell.exe") and FileName =~ "node.exe"
   or (FileName =~ "node.exe" and ProcessCommandLine has_any ("\\AppData\\","\\Temp\\","\\ProgramData\\") and ProcessCommandLine endswith ".js")
   or ProcessCommandLine has_any ("VfZUSQi6oerKau.js","sysuu2etiprun.js","reset.ps1","AppData\\Local\\Nodejs")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

### H5 — node.exe recon burst (execSync fingerprinting)
```kql
DeviceProcessEvents
| where InitiatingProcessFileName =~ "node.exe"
| where FileName in~ ("systeminfo.exe","whoami.exe","ipconfig.exe","tasklist.exe","net.exe","net1.exe","nltest.exe","wmic.exe")
| summarize recon=make_set(FileName), n=dcount(FileName) by DeviceName, InitiatingProcessId, bin(Timestamp, 5m)
| where n >= 3
```

### H6 — PowerShell WebClient bulk exfil
```kql
DeviceEvents
| where ActionType == "PowerShellCommand"
| where AdditionalFields has "WebClient" and AdditionalFields has "UploadFile"
| where AdditionalFields has_any ("/success",":10443","amazonaws.com","putio","wasabi")
| project Timestamp, DeviceName, AdditionalFields
```

---

## Splunk — SPL

### S1 — node.exe to external :3001
```spl
index=edr (process_name="node.exe" OR Image="*\\node.exe") dest_port=3001
| search NOT (dest_ip=10.0.0.0/8 OR dest_ip=192.168.0.0/16 OR dest_ip=172.16.0.0/12 OR dest_ip=127.0.0.0/8)
| table _time host dest_ip process
```

### S2 — Ethereum RPC lookup from node.exe (then correlate with S1 on host within 5m)
```spl
index=edr (process_name="node.exe") (query="eth.llamarpc.com" OR query="rpc.flashbots.net" OR query="eth.drpc.org" OR query="ethereum-rpc.publicnode.com" OR query="mainnet.gateway.tenderly.co" OR query="rpc.mevblocker.io" OR query="eth-mainnet.public.blastapi.io" OR query="rpc.payload.de" OR query="mainnet.eth.cloud.ava.do" OR query="eth.merkle.io")
| table _time host query
```

### S3 — Known IP set
```spl
index=* [| inputlookup muddywater_ips.csv | fields ip | rename ip as dest_ip]
| stats count by _time host dest_ip dest_port
```

### S4 — KeyC2 UDP/1269
```spl
index=netflow transport=udp dest_port=1269
| search NOT (dest_ip=10.0.0.0/8 OR dest_ip=192.168.0.0/16 OR dest_ip=172.16.0.0/12)
| table _time src_ip dest_ip
```

### S5 — Exfil POST /success or :10443
```spl
index=proxy (uri_path="/success" OR dest_port=10443) http_method=POST
| table _time src_ip dest_ip dest_port uri_path bytes_out
```

---

## Chain-monitoring (if you watch Ethereum)
Watch for the `StringChanged` event topic `0x3ca6280dac32fee85e9d3d81188d59eed7e4966e5b3df13a910924cf6ade2d47` across the contract family — a new emission means the operator rotated/added a C2. This is the one signal that surfaces *future* infrastructure before any scanner.
