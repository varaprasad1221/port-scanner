# Port Scanner

Simple multithreaded TCP port scanner for quickly checking open ports on a host.

## Features
- Parses single ports and ranges (e.g., `80`, `1-1000`, `22,80,443,8080`)
- Concurrent scanning with configurable worker count
- Reports open ports with common service names
- Optional verbose output for closed and filtered ports

## Requirements
- Python 3.8+

## Usage
```bash
python port_scanner.py <host> -p <ports> [--threads N] [-t TIMEOUT] [-v]
```

Examples:
- Scan a single port: `python port_scanner.py 192.168.1.1 -p 80`
- Scan a range: `python port_scanner.py example.com -p 1-1000`
- Mix ports and ranges: `python port_scanner.py 10.0.0.1 -p 22,80,443,8080`
- Increase concurrency: `python port_scanner.py localhost -p 1-65535 --threads 200`

## Notes
- Scans use TCP connect attempts; filtered ports are typically due to firewalls or timeouts.
- Be sure you have permission to scan the target host.

## Output
- Summary includes counts for open ports (and closed/filtered when `-v` is set) plus elapsed time.
- Open ports are listed with detected service names where known.

