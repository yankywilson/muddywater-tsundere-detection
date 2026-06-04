#!/usr/bin/env python3
"""
Proof of concept — resolve the PUBLICLY-DISCLOSED MuddyWater "Tsundere" EtherHiding dead-drop.

Reproduces the already-published technique: the implant reads its C2 from an Ethereum
contract via getString(address); the returned string is a ws://<ip>:3001 URL.

SAFETY:
  - READ-ONLY. One passive eth_call against a PUBLIC Ethereum RPC node.
  - Touches only the blockchain. Does NOT connect to any resolved C2.
  - No private keys, no transactions, no writes.

Validates the disclosed foundation only. Not for contacting live operator infra.
"""

import json
import urllib.request

# --- Publicly disclosed values ------------------------------------------------
RPC_URL  = "https://eth.llamarpc.com"                    # public node
CONTRACT = "0x2B77671cfEE4907776a95abbb9681eee598c102E"  # disclosed dead-drop
ACCOUNT  = "0x002E9Eb388CBd72bad2e1409306af719D0DB15e4"  # disclosed query arg
SELECTOR = "0x7d434425"                                   # getString(address)


def _encode_address_arg(addr: str) -> str:
    """ABI-encode an address as a 32-byte (64 hex char) left-padded word."""
    return addr.lower().replace("0x", "").rjust(64, "0")


def eth_call() -> str:
    """Passive eth_call reading the contract's stored string. Returns hex result."""
    data = SELECTOR + _encode_address_arg(ACCOUNT)
    payload = {
        "jsonrpc": "2.0",
        "method": "eth_call",
        "params": [{"to": CONTRACT, "data": data}, "latest"],
        "id": 1,
    }
    req = urllib.request.Request(
        RPC_URL,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        body = json.load(resp)
    if "error" in body:
        raise RuntimeError(f"RPC error: {body['error']}")
    return body["result"]


def decode_abi_string(hex_result: str) -> str:
    """Decode an ABI-encoded dynamic string: [offset][length][data]."""
    raw = bytes.fromhex(hex_result[2:])
    length = int.from_bytes(raw[32:64], "big")
    return raw[64:64 + length].decode("utf-8", errors="replace")


def main() -> None:
    print("[*] Reading publicly-disclosed dead-drop (read-only, blockchain only)...")
    print(f"    contract = {CONTRACT}")
    print(f"    account  = {ACCOUNT}")
    c2 = decode_abi_string(eth_call())
    print(f"\n[+] Resolved dead-drop value: {c2}")
    print("\n[!] OPSEC: do NOT connect to the resolved C2 from analyst infrastructure.")
    print("    This PoC validates the disclosed mechanism only.")


if __name__ == "__main__":
    main()
