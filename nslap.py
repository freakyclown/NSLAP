#!/usr/bin/env python3
"""
Non-Standard Listening Application/Port scanner - NSLAP.
Written by FC aka Freakyclown

This version allows users to define custom protocol tests via YAML configuration files.
Each test is defined in a separate YAML file in the tests/ directory.

Usage:
    python nslap.py targets.txt --tests-dir tests/
    python nslap.py 192.168.1.0/24 --profile enterprise
    python nslap.py 10.0.0.1 --test quic.yaml

Greetz: w00w00, F8al, Deathspirate, InsiderPHD, TomNomNom, Ooda, BoBo, 


░▒▓███████▓▒░ ░▒▓███████▓▒░▒▓█▓▒░       ░▒▓██████▓▒░░▒▓███████▓▒░  
░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░      ░▒▓█▓▒░      ░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░ 
░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░      ░▒▓█▓▒░      ░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░ 
░▒▓█▓▒░░▒▓█▓▒░░▒▓██████▓▒░░▒▓█▓▒░      ░▒▓████████▓▒░▒▓███████▓▒░  
░▒▓█▓▒░░▒▓█▓▒░      ░▒▓█▓▒░▒▓█▓▒░      ░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░        
░▒▓█▓▒░░▒▓█▓▒░      ░▒▓█▓▒░▒▓█▓▒░      ░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░        
░▒▓█▓▒░░▒▓█▓▒░▒▓███████▓▒░░▒▓████████▓▒░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░        
              CrackedBy: Freakyclown@w00w00                                                     
                                                                   
"""

import argparse
import ipaddress
import socket
import sys
import json
import csv
import random
import os
import yaml
from concurrent.futures import ThreadPoolExecutor, as_completed
from scapy.all import IP, UDP, TCP, Raw, sr1, RandShort, conf, L3RawSocket

conf.L3socket = L3RawSocket
conf.use_pcap = False
conf.verb = 0

class TestConfig:
    """Represents a single protocol test configuration"""
    
    def __init__(self, config_dict, filename):
        self.filename = filename
        self.name = config_dict.get('name', 'Unknown')
        self.description = config_dict.get('description', '')
        self.protocol = config_dict.get('protocol', 'tcp')
        self.port = config_dict.get('port', 80)
        self.timeout = config_dict.get('timeout', 1.0)
        self.enabled = config_dict.get('enabled', True)
        self.profile = config_dict.get('profile', 'default')
        self.packet_config = config_dict.get('packet', {})
        self.response_config = config_dict.get('response', {})
        self.tags = config_dict.get('tags', [])
    
    def build_packet(self, dst_ip):
        """Build a packet based on the configuration"""
        if self.packet_config.get('type') == 'raw':
            return self._build_raw_packet(dst_ip)
        elif self.packet_config.get('type') == 'tcp_syn':
            return self._build_tcp_syn_packet(dst_ip)
        else:
            raise ValueError(f"Unknown packet type: {self.packet_config.get('type')}")
    
    def _build_raw_packet(self, dst_ip):
        """Build a raw UDP packet"""
        payload_hex = self.packet_config.get('payload', '')
        
        # Handle Python expressions in payload (like "c000000001" + "00" * 1195)
        if '+' in payload_hex and '*' in payload_hex:
            try:
                # Evaluate Python expression safely
                payload_hex = eval(payload_hex)
            except:
                pass  # If evaluation fails, use original string
        
        # Handle random fields
        if 'random_fields' in self.packet_config:
            for field in self.packet_config['random_fields']:
                if field['name'] == 'transaction_id' and field['length'] == 12:
                    # Generate random 12-byte transaction ID for STUN
                    random_bytes = random.getrandbits(96).to_bytes(12, "big")
                    payload_hex = payload_hex.replace('random12', random_bytes.hex())
        
        # Convert hex string to bytes
        try:
            payload_bytes = bytes.fromhex(payload_hex)
        except ValueError:
            # If hex conversion fails, treat as literal string
            payload_bytes = payload_hex.encode()
        
        return IP(dst=dst_ip)/UDP(sport=RandShort(), dport=self.port)/Raw(payload_bytes)
    
    def _build_tcp_syn_packet(self, dst_ip):
        """Build a TCP SYN packet"""
        flags = self.packet_config.get('flags', 'S')
        return IP(dst=dst_ip)/TCP(sport=RandShort(), dport=self.port, flags=flags)
    
    def classify_response(self, packet):
        """Classify if a response packet indicates a live host"""
        if not packet:
            return False
            
        classifications = self.response_config.get('classification', [])
        
        for classification in classifications:
            if classification == 'tcp_syn_ack' and packet.haslayer(TCP):
                flags = packet[TCP].flags
                if flags & 0x12:  # SYN-ACK
                    return True
            elif classification == 'tcp_rst' and packet.haslayer(TCP):
                flags = packet[TCP].flags
                if flags & 0x04:  # RST
                    return True
            elif classification == 'tcp_ack' and packet.haslayer(TCP):
                flags = packet[TCP].flags
                if flags & 0x10:  # ACK
                    return True
            elif classification == 'udp_response' and packet.haslayer(UDP):
                return True
            elif classification == 'icmp_response' and packet.haslayer(IP) and packet.proto == 1:
                return True
            elif classification == 'raw_response' and packet.haslayer(IP) and packet.haslayer(Raw):
                return True
        
        return False

class TestLoader:
    """Loads and manages test configurations from YAML files"""
    
    def __init__(self, tests_dir="tests"):
        self.tests_dir = tests_dir
        self.tests = {}
        self.load_tests()
    
    def load_tests(self):
        """Load all YAML test configurations from the tests directory"""
        if not os.path.exists(self.tests_dir):
            print(f"Warning: Tests directory '{self.tests_dir}' not found")
            return
        
        for filename in os.listdir(self.tests_dir):
            if filename.endswith('.yaml') or filename.endswith('.yml'):
                filepath = os.path.join(self.tests_dir, filename)
                try:
                    with open(filepath, 'r') as f:
                        config_dict = yaml.safe_load(f)
                        test_config = TestConfig(config_dict, filename)
                        self.tests[test_config.name] = test_config
                except Exception as e:
                    print(f"Error loading test {filename}: {e}")
    
    def get_enabled_tests(self, profile=None, specific_tests=None):
        """Get enabled tests, optionally filtered by profile or specific test names"""
        enabled_tests = []
        
        for test_name, test_config in self.tests.items():
            if not test_config.enabled:
                continue
            
            if specific_tests and test_name not in specific_tests:
                continue
                
            if profile and test_config.profile != profile and test_config.profile != 'default':
                continue
                
            enabled_tests.append((test_name, test_config))
        
        return enabled_tests
    
    def list_tests(self):
        """List all available tests"""
        print("Available tests:")
        for test_name, test_config in self.tests.items():
            status = "✓" if test_config.enabled else "✗"
            profile = f" [{test_config.profile}]" if test_config.profile != 'default' else ""
            print(f"  {status} {test_name}{profile} - {test_config.description}")

def is_ip(s):
    """Check if string is a valid IP address"""
    try:
        ipaddress.ip_address(s)
        return True
    except:
        return False

def expand_targets(inputs):
    """Expand IP addresses and CIDR ranges into a list of individual IPs"""
    out = set()
    for s in inputs:
        s = s.strip()
        if not s:
            continue
        try:
            if "/" in s:
                net = ipaddress.ip_network(s, strict=False)
                for ip in net.hosts():
                    out.add(str(ip))
            else:
                out.add(str(ipaddress.ip_address(s)))
        except:
            pass
    return sorted(out)

def probe_host(ip, test_name, test_config, timeout=1.0):
    """Probe a single host with a single test"""
    try:
        packet = test_config.build_packet(ip)
        response = sr1(packet, timeout=timeout, verbose=0)
        
        if response and test_config.classify_response(response):
            return test_name, True
    except Exception as e:
        pass
    
    return test_name, False

def scan_host(ip, tests, timeout=1.0):
    """Scan a single host with all enabled tests"""
    results = {test_name: False for test_name, _ in tests}
    
    for test_name, test_config in tests:
        test_timeout = test_config.timeout if test_config.timeout else timeout
        test_name_result, is_live = probe_host(ip, test_name, test_config, test_timeout)
        results[test_name_result] = is_live
    
    return results

def main():
    parser = argparse.ArgumentParser(description="Multi-Protocol Host Discovery with YAML Configuration")
    parser.add_argument("targets", nargs="*", help="IPs or CIDRs to scan")
    parser.add_argument("--in", dest="infile", help="File with IPs/CIDRs")
    parser.add_argument("--tests-dir", default="tests", help="Directory containing YAML test configurations")
    parser.add_argument("--profile", choices=["default", "enterprise", "vpn", "iot"], 
                       help="Profile to filter tests by")
    parser.add_argument("--test", action="append", help="Specific test(s) to run (can be used multiple times)")
    parser.add_argument("--list-tests", action="store_true", help="List available tests and exit")
    parser.add_argument("--json", help="Output results to JSON file")
    parser.add_argument("--csv", help="Output results to CSV file")
    parser.add_argument("-q", "--quiet", action="store_true", help="Quiet output (only live hosts)")
    parser.add_argument("--workers", type=int, default=200, help="Number of worker threads")
    parser.add_argument("--timeout", type=float, default=1.0, help="Default timeout for probes")
    
    args = parser.parse_args()
    
    # Initialize test loader
    test_loader = TestLoader(args.tests_dir)
    
    # List tests if requested
    if args.list_tests:
        test_loader.list_tests()
        return
    
    # Get enabled tests
    tests = test_loader.get_enabled_tests(profile=args.profile, specific_tests=args.test)
    
    if not tests:
        print("No enabled tests found")
        if args.profile:
            print(f"Try: --profile default or check tests in {args.tests_dir}/")
        sys.exit(1)
    
    print(f"Running {len(tests)} tests: {', '.join([name for name, _ in tests])}")
    
    # Parse targets
    inputs = list(args.targets)
    if args.infile:
        try:
            with open(args.infile, 'r') as f:
                inputs.extend(f.read().splitlines())
        except FileNotFoundError:
            print(f"Error: Input file '{args.infile}' not found")
            sys.exit(1)
    
    targets = expand_targets(inputs)
    if not targets:
        print("No valid targets found")
        sys.exit(1)
    
    print(f"Scanning {len(targets)} targets...")
    
    # Run scans
    results = {}
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(scan_host, ip, tests, args.timeout): ip for ip in targets}
        
        for future in as_completed(futures):
            ip = futures[future]
            try:
                host_results = future.result()
                results[ip] = host_results
            except Exception as e:
                print(f"Error scanning {ip}: {e}")
                results[ip] = {test_name: False for test_name, _ in tests}
    
    # Output results
    if args.quiet and not (args.csv or args.json):
        for ip, host_results in results.items():
            if any(host_results.values()):
                print(ip)
        return
    
    # Prepare output data
    rows = []
    for ip, host_results in results.items():
        row = {
            "ip": ip,
            "live": int(any(host_results.values())),
            **{test_name: int(is_live) for test_name, is_live in host_results.items()}
        }
        rows.append(row)
    
    if args.json:
        with open(args.json, "w") as f:
            json.dump(rows, f, indent=2)
        print(f"Results saved to {args.json}")
    elif args.csv:
        with open(args.csv, "w", newline="") as f:
            if rows:
                writer = csv.DictWriter(f, fieldnames=rows[0].keys())
                writer.writeheader()
                writer.writerows(rows)
        print(f"Results saved to {args.csv}")
    else:
        # Console output
        if rows:
            print(",".join(rows[0].keys()))
            for row in rows:
                print(",".join(str(row[k]) for k in rows[0].keys()))

if __name__ == "__main__":
    main()
