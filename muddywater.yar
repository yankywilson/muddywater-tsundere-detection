/*
   MuddyWater detection — YARA
   Author: Yaakov Wilson   Updated: 2026-06-04
   Scope: file-based detection for the Tsundere chain + ArenaC2 decoy.
   These match distinctive, non-secret strings/structure — defensive use.
   Validate against your own goodware corpus before broad deployment.
*/

rule MuddyWater_Tsundere_package_json
{
    meta:
        description = "Tsundere Node.js bot package.json (ws + ethers deps)"
        author = "Yaakov Wilson"
        reference = "https://github.com/yaakovwilson/muddywater-detection"
        date = "2026-06-04"
        mitre = "T1102.001, T1059.007"
    strings:
        $name = "\"name\": \"system-service\""
        $desc = "\"System service setup\""
        $ws = "\"ws\""
        $eth = "\"ethers\""
    condition:
        filesize < 4KB and $name and $desc and $ws and $eth
}

rule MuddyWater_Tsundere_etherhiding_config
{
    meta:
        description = "Tsundere bot: EtherHiding contract + public RPC node list"
        author = "Yaakov Wilson"
        reference = "https://github.com/yaakovwilson/muddywater-detection"
        date = "2026-06-04"
        mitre = "T1102.001"
    strings:
        $contract = "0x2B77671cfEE4907776a95abbb9681eee598c102E" nocase
        $arg = "0x002E9Eb388CBd72bad2e1409306af719D0DB15e4" nocase
        $rpc1 = "eth.llamarpc.com"
        $rpc2 = "rpc.flashbots.net"
        $rpc3 = "ethereum-rpc.publicnode.com"
        $rpc4 = "eth.drpc.org"
        $ws = "ws://" 
        $port = ":3001"
    condition:
        $contract or $arg or (3 of ($rpc*) and $ws and $port)
}

rule MuddyWater_Tsundere_loader_filenames
{
    meta:
        description = "Tsundere loader/launcher/bot filenames and install path"
        author = "Yaakov Wilson"
        reference = "https://github.com/yaakovwilson/muddywater-detection"
        date = "2026-06-04"
        mitre = "T1059.001, T1547.001"
    strings:
        $f1 = "VfZUSQi6oerKau.js"
        $f2 = "sysuu2etiprun.js"
        $path = "AppData\\Local\\Nodejs" nocase
        $run = "CurrentVersion\\Run" nocase
    condition:
        any of ($f1, $f2) or ($path and $run)
}

rule MuddyWater_ArenaC2_decoy_page
{
    meta:
        description = "ArenaC2 'ArenaReport' decoy landing page / tasking endpoints"
        author = "Yaakov Wilson"
        reference = "https://github.com/yaakovwilson/muddywater-detection"
        date = "2026-06-04"
        mitre = "T1071.001, T1573.001"
    strings:
        $brand = "ArenaReport" nocase
        $e1 = "/sort"
        $e2 = "/deliver"
        $e3 = "/redirect"
        $stage = "ConsoleApplicationen.exe"
    condition:
        $brand or $stage or (2 of ($e1, $e2, $e3))
}
