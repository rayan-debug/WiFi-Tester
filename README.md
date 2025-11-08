# WiFi Password Testing and Cracking Tool

WARNING: This tool is provided for authorized penetration testing and educational purposes only. Do NOT use it against networks you do not own or do not have explicit written permission to test. Unauthorized access to networks is illegal.

This repository contains a Python script (`wifi_cracker.py`) that implements a minimal, educational WiFi password strength testing and cracking toolkit. It includes:

- Password strength evaluation
- Dictionary-based password testing (against a provided wordlist)
- Brute-force testing with a customizable character set
- Simple wordlist generation helper
- (Partial) handshake parsing using Scapy (for use with captured handshakes)

This is intentionally a simplified, demonstrative implementation. For real-world WiFi auditing, use mature tools such as Aircrack-ng, hashcat, and Wireshark.

## Files

- `wifi_cracker.py` — Main Python script.
- `requirements.txt` — Python dependencies.
- `README.md` — This file.

## Quick setup

Requirements: Python 3.8+ recommended.

1) Create a virtual environment (recommended)

PowerShell (Windows):

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
python3 -m venv .venv; source .venv/bin/activate
```

2) Install Python requirements

PowerShell / Bash:

```powershell
pip install -r requirements.txt
```

3) (Optional) System packages for packet capture and GPU cracking

- On Debian/Ubuntu: sudo apt-get install aircrack-ng wireshark tcpdump libpcap-dev
- On Windows: install Npcap (for packet capture) and use tools like Wireshark / Aircrack-ng builds for Windows

## Usage examples

1) Evaluate password strength

```powershell
python wifi_cracker.py --evaluate "MyWiFiPass123!"
```

2) Dictionary attack (requires a wordlist and optionally a handshake .pcap)

```powershell
python wifi_cracker.py --ssid "TARGET_NETWORK" --bssid "AA:BB:CC:DD:EE:FF" --pcap handshake.pcap --wordlist rockyou.txt --dict-attack
```

3) Brute-force attack

```powershell
python wifi_cracker.py --ssid "TARGET_NETWORK" --pcap handshake.pcap --brute-force --charset "abc123" --min-len 6 --max-len 8
```

4) Generate a custom wordlist

```powershell
python wifi_cracker.py --gen-wordlist custom_list.txt --patterns "admin{n}" "wifi{n}" "guest{y}" --gen-count 5000
```

## Notes & Limitations

- The handshake verification in this educational script is a placeholder and not suitable for real cracking; real implementations require accurate EAPOL/ MIC calculation and proper hccapx/hccap format conversion for tools like hashcat.
- For real capture and cracking workflows, prefer `aircrack-ng` and `hashcat`.
- Scapy is optional; without it you can't parse PCAP handshakes in this script.
- Elevated privileges are often required for packet capture and interface operations.

## Legal / Ethical

Only use this repository against systems you own or have explicit written permission to test. The author is not responsible for misuse.

## Contributing

This is a small educational example. Contributions that improve safety checks, add tests, or better separate UI from core logic are welcome.
