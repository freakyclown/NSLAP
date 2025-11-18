# NSLAP - YAML Configuration Version

Multi-Protocol Host Discovery tool with YAML-based test configurations.
Written by FC aka Freakyclown


## Overview

This version of nslap allows users to define custom protocol tests via YAML configuration files. Each test is defined in a separate YAML file in the `tests/` directory, making it easy to add new protocols and customize existing ones.

## Features

- **YAML-based test configuration**: Define tests in separate YAML files
- **Profile support**: Group tests by profiles (default, enterprise, vpn, iot)
- **Extensible**: Easy to add new protocol tests
- **Multi-threaded**: Fast scanning with configurable worker threads
- **Multiple output formats**: Console, JSON, CSV
- **Flexible targeting**: Support for individual IPs, CIDR ranges, and file input

## Installation

```bash
pip install -r requirements.txt
```

## Quick Start

1. **List available tests:**
   ```bash
   python nslap.py --list-tests
   ```

2. **Scan a single IP:**
   ```bash
   python nslap.py 192.168.1.1
   ```

3. **Scan a subnet:**
   ```bash
   python nslap.py 192.168.1.0/24
   ```

4. **Use a specific profile:**
   ```bash
   python nslap.py 10.0.0.0/8 --profile enterprise
   ```

5. **Run specific tests:**
   ```bash
   python nslap.py 192.168.1.1 --test quic --test stun
   ```

## YAML Test Configuration

Each test is defined in a separate YAML file in the `tests/` directory. Here's the structure:

### Basic Structure

```yaml
name: "Test Name"
description: "Description of what this test does"
protocol: "tcp"  # or "udp"
port: 443
timeout: 1.0
enabled: true
profile: "default"  # or "enterprise", "vpn", "iot"

packet:
  type: "raw"  # or "tcp_syn"
  payload: "hex_string_here"
  encoding: "hex"
  # Optional: random fields for dynamic content
  random_fields:
    - name: "transaction_id"
      offset: 8
      length: 12

response:
  classification:
    - "tcp_syn_ack"
    - "tcp_rst"
    - "udp_response"
    - "icmp_response"
    - "raw_response"

tags:
  - "protocol_name"
  - "category"
```

### Packet Types

#### Raw UDP Packets
```yaml
packet:
  type: "raw"
  payload: "c000000001" + "00" * 1195  # QUIC Initial
  encoding: "hex"
```

#### TCP SYN Packets
```yaml
packet:
  type: "tcp_syn"
  flags: "S"  # SYN flag
```

### Response Classifications

- `tcp_syn_ack`: TCP SYN-ACK response
- `tcp_rst`: TCP RST response  
- `tcp_ack`: TCP ACK response
- `udp_response`: Any UDP response
- `icmp_response`: ICMP response (host unreachable, etc.)
- `raw_response`: Raw IP response

### Profiles

Tests can be grouped into profiles:
- `default`: Always enabled unless specified otherwise
- `enterprise`: Enterprise services (LDAP, Kerberos, etc.)
- `vpn`: VPN protocols (OpenVPN, IPSec, etc.)
- `iot`: IoT protocols (MQTT, CoAP, etc.)

## Command Line Options

```
positional arguments:
  targets               IPs or CIDRs to scan

options:
  -h, --help            show this help message and exit
  --in INFILE           File with IPs/CIDRs
  --tests-dir DIR       Directory containing YAML test configurations
  --profile {default,enterprise,vpn,iot}
                        Profile to filter tests by
  --test TEST           Specific test(s) to run (can be used multiple times)
  --list-tests          List available tests and exit
  --json FILE           Output results to JSON file
  --csv FILE            Output results to CSV file
  -q, --quiet           Quiet output (only live hosts)
  --workers N           Number of worker threads (default: 200)
  --timeout SECONDS     Default timeout for probes (default: 1.0)
```

## Examples

### Basic Usage
```bash
# Scan a single host
python nslap.py 192.168.1.1

# Scan a subnet
python nslap.py 192.168.1.0/24

# Scan from file
python nslap.py --in targets.txt
```

### Profile-based Scanning
```bash
# Enterprise services only
python nslap.py 10.0.0.0/8 --profile enterprise

# VPN services only  
python nslap.py 172.16.0.0/16 --profile vpn

# IoT services only
python nslap.py 192.168.100.0/24 --profile iot
```

### Specific Tests
```bash
# Run only QUIC and STUN tests
python nslap.py 192.168.1.1 --test quic --test stun

# Run a single test
python nslap.py 192.168.1.1 --test dot
```

### Output Formats
```bash
# JSON output
python nslap.py 192.168.1.0/24 --json results.json

# CSV output
python nslap.py 192.168.1.0/24 --csv results.csv

# Quiet mode (only live hosts)
python nslap.py 192.168.1.0/24 --quiet
```

## Creating Custom Tests

1. Create a new YAML file in the `tests/` directory
2. Define the test configuration following the structure above
3. Test your configuration:
   ```bash
   python nslap.py --list-tests
   python nslap.py 192.168.1.1 --test your_test_name
   ```

### Example Custom Test

Create `tests/custom_http.yaml`:
```yaml
name: "Custom HTTP"
description: "Custom HTTP probe on port 8080"
protocol: "tcp"
port: 8080
timeout: 2.0
enabled: true
profile: "custom"

packet:
  type: "tcp_syn"
  flags: "S"

response:
  classification:
    - "tcp_syn_ack"
    - "tcp_rst"

tags:
  - "http"
  - "custom"
```

## Default Tests

The tool comes with several pre-configured tests:

- **QUIC UDP/443**: QUIC Initial packet probe
- **STUN UDP/3478**: STUN Binding Request probe  
- **DoT TCP/853**: DNS over TLS SYN probe
- **Alt-HTTPS TCP/8443**: Alternative HTTPS SYN probe
- **LDAP TCP/389**: LDAP probe (enterprise profile)
- **OpenVPN UDP/1194**: OpenVPN probe (vpn profile)
- **MQTT TCP/1883**: MQTT broker probe (iot profile)

## Performance

- Default: 200 worker threads
- Adjust with `--workers` parameter
- Timeout per test configurable in YAML or via `--timeout`
- Memory efficient for large target lists

## Troubleshooting

1. **No tests found**: Check that `tests/` directory exists and contains YAML files
2. **Permission denied**: Run with appropriate privileges for raw socket access
3. **Tests not loading**: Check YAML syntax and file permissions
4. **No responses**: Verify network connectivity and firewall settings




