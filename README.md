# NetRecon 🔍

**Fast network reconnaissance multi-tool with async port scanning and CVE lookup**

NetRecon is a high-performance Python tool for network reconnaissance that combines speed with comprehensive service detection and vulnerability assessment.

## Features

🚀 **Fast Async Port Scanner**
- TCP connect scan (default) + SYN scan mode (requires root)
- Asyncio-based scanning — scan 1000+ ports in seconds
- Support for single IP, CIDR ranges, and comma-separated targets
- Top-ports presets (top 100, 1000) based on common services

🔍 **Service Fingerprinting**
- Banner grabbing on open ports
- Parse banners to identify service name + version
- Common protocol handlers: HTTP, SSH, SMTP, FTP, MySQL, etc.

🛡️ **CVE Lookup**
- Match detected services against local CVE database
- 500+ common CVEs for popular services included
- Color-coded severity levels (critical/high in red)

🎨 **Rich CLI Interface**
- Clean colored terminal output
- JSON export support
- Self-test functionality
- Progress indicators

## Quick Start

```bash
# Install
cd netrecon/
pip install -e .

# Basic scan
netrecon scan 192.168.1.1

# Scan with fingerprinting and CVE lookup
netrecon scan 192.168.1.0/24 --fingerprint --cve

# Deep scan single host
netrecon fingerprint 192.168.1.1

# Self-test
netrecon scan --self-test
```

## Usage Examples

```bash
# Single IP with top 100 ports
netrecon scan 192.168.1.1 --top-ports 100

# CIDR range with custom ports
netrecon scan 192.168.1.0/24 --ports 22,80,443,8080

# Multiple targets with fingerprinting
netrecon scan 192.168.1.1,10.0.0.1 --fingerprint --threads 100

# Export results to JSON
netrecon scan 192.168.1.0/24 -o results.json

# SYN scan (requires root)
sudo netrecon scan 192.168.1.1 --syn --top-ports 1000
```

## Commands

### `scan`
Fast port scanning with optional fingerprinting

```bash
netrecon scan <target> [OPTIONS]
```

**Options:**
- `--ports`: Comma-separated port list (default: top 100)
- `--top-ports`: Use top N ports (100, 1000)
- `--fingerprint`: Enable service fingerprinting
- `--cve`: Enable CVE lookup
- `--syn`: Use SYN scan (requires root)
- `--timeout`: Connection timeout in seconds (default: 1)
- `--threads`: Max concurrent connections (default: 100)
- `-o, --output`: Output file (JSON format)

### `fingerprint`
Deep service analysis of a single host

```bash
netrecon fingerprint <target> [OPTIONS]
```

**Options:**
- `--ports`: Comma-separated port list
- `--cve`: Enable CVE lookup
- `--timeout`: Connection timeout in seconds

## Target Formats

- **Single IP**: `192.168.1.1`
- **CIDR Range**: `192.168.1.0/24`
- **Multiple IPs**: `192.168.1.1,10.0.0.1,172.16.1.1`
- **Self-test**: `--self-test` (scans localhost)

## Safety Features

- ⚠️ **Explicit targets only** — No default scanning
- 🛡️ **Rate limiting** — Prevents overwhelming targets
- 📝 **Audit trail** — All scans logged
- 🚫 **No automated exploitation** — Information gathering only

## Requirements

- Python 3.10+
- Linux/Unix environment
- Root privileges for SYN scanning (optional)

## Installation

```bash
git clone https://github.com/netrecon/netrecon.git
cd netrecon
pip install -e .
```

## Development

```bash
# Install in development mode
pip install -e .

# Run tests
python -m pytest tests/

# Format code
black netrecon/
```

## License

MIT License — See LICENSE file for details.

## Disclaimer

⚠️ **For authorized security testing only.** NetRecon is intended for network administrators and security professionals testing their own systems or systems they have explicit permission to test. Unauthorized network scanning may be illegal in your jurisdiction.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

---

**NetRecon** — Fast, safe, comprehensive network reconnaissance.