#!/usr/bin/env python3
"""
Port Scanner - A simple and efficient TCP port scanner implementation
"""

import socket
import sys
import argparse
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Tuple


class PortScanner:
    """TCP Port Scanner class"""
    
    def __init__(self, host: str, timeout: float = 1.0):
        """
        Initialize the port scanner
        
        Args:
            host: Target hostname or IP address
            timeout: Connection timeout in seconds
        """
        self.host = host
        self.timeout = timeout
        self.open_ports = []
        self.closed_ports = []
        self.filtered_ports = []
        
    def scan_port(self, port: int) -> Tuple[int, str]:
        """
        Scan a single port
        
        Args:
            port: Port number to scan
            
        Returns:
            Tuple of (port_number, status)
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.host, port))
            sock.close()
            
            if result == 0:
                return (port, "open")
            else:
                return (port, "closed")
                
        except socket.timeout:
            return (port, "filtered")
        except socket.error:
            return (port, "filtered")
        except Exception as e:
            return (port, f"error: {str(e)}")
    
    def get_service_name(self, port: int) -> str:
        """
        Get service name for a common port
        
        Args:
            port: Port number
            
        Returns:
            Service name or 'unknown'
        """
        common_ports = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            445: "SMB",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            8080: "HTTP-Proxy",
            8443: "HTTPS-Alt",
        }
        return common_ports.get(port, "unknown")
    
    def scan_range(self, ports: List[int], max_workers: int = 100) -> dict:
        """
        Scan a range of ports using multithreading
        
        Args:
            ports: List of port numbers to scan
            max_workers: Maximum number of concurrent threads
            
        Returns:
            Dictionary with scan results
        """
        print(f"\n[*] Scanning {self.host} for {len(ports)} ports...")
        print(f"[*] Using {max_workers} concurrent threads\n")
        
        start_time = time.time()
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all port scans
            future_to_port = {
                executor.submit(self.scan_port, port): port 
                for port in ports
            }
            
            # Collect results as they complete
            for future in as_completed(future_to_port):
                port, status = future.result()
                
                if status == "open":
                    self.open_ports.append(port)
                    service = self.get_service_name(port)
                    print(f"[+] Port {port:5d} is OPEN     - {service}")
                elif status == "closed":
                    self.closed_ports.append(port)
                elif status == "filtered":
                    self.filtered_ports.append(port)
        
        elapsed_time = time.time() - start_time
        
        return {
            "open": self.open_ports,
            "closed": self.closed_ports,
            "filtered": self.filtered_ports,
            "elapsed_time": elapsed_time
        }
    
    def parse_ports(self, port_string: str) -> List[int]:
        """
        Parse port string into list of port numbers
        Supports formats: 80, 1-1000, 80,443,8080, 1-100,200-300
        
        Args:
            port_string: Port specification string
            
        Returns:
            List of port numbers
        """
        ports = []
        
        # Split by comma for multiple ranges
        parts = port_string.split(',')
        
        for part in parts:
            part = part.strip()
            
            if '-' in part:
                # Handle range
                start, end = part.split('-')
                try:
                    start_port = int(start.strip())
                    end_port = int(end.strip())
                    if start_port > end_port:
                        start_port, end_port = end_port, start_port
                    ports.extend(range(start_port, end_port + 1))
                except ValueError:
                    print(f"[!] Invalid port range: {part}")
            else:
                # Single port
                try:
                    ports.append(int(part))
                except ValueError:
                    print(f"[!] Invalid port: {part}")
        
        # Remove duplicates and sort
        return sorted(list(set(ports)))


def main():
    """Main function to run the port scanner"""
    parser = argparse.ArgumentParser(
        description="TCP Port Scanner - Scan for open ports on a target host",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python port_scanner.py 192.168.1.1 -p 80
  python port_scanner.py example.com -p 1-1000
  python port_scanner.py 10.0.0.1 -p 22,80,443,8080
  python port_scanner.py localhost -p 1-65535 --threads 200
        """
    )
    
    parser.add_argument(
        "host",
        help="Target hostname or IP address"
    )
    
    parser.add_argument(
        "-p", "--ports",
        default="1-1000",
        help="Ports to scan (default: 1-1000). Examples: 80, 1-1000, 22,80,443,8080"
    )
    
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0,
        help="Connection timeout in seconds (default: 1.0)"
    )
    
    parser.add_argument(
        "--threads",
        type=int,
        default=100,
        help="Number of concurrent threads (default: 100)"
    )
    
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show closed and filtered ports"
    )
    
    args = parser.parse_args()
    
    # Create scanner instance
    scanner = PortScanner(args.host, timeout=args.timeout)
    
    # Parse ports
    try:
        ports = scanner.parse_ports(args.ports)
    except Exception as e:
        print(f"[!] Error parsing ports: {e}")
        sys.exit(1)
    
    if not ports:
        print("[!] No valid ports to scan")
        sys.exit(1)
    
    # Perform scan
    try:
        results = scanner.scan_range(ports, max_workers=args.threads)
        
        # Print summary
        print("\n" + "="*60)
        print("SCAN SUMMARY")
        print("="*60)
        print(f"Target: {args.host}")
        print(f"Ports scanned: {len(ports)}")
        print(f"Open ports: {len(results['open'])}")
        
        if args.verbose:
            print(f"Closed ports: {len(results['closed'])}")
            print(f"Filtered ports: {len(results['filtered'])}")
        
        print(f"Time elapsed: {results['elapsed_time']:.2f} seconds")
        
        if results['open']:
            print(f"\nOpen ports: {', '.join(map(str, results['open']))}")
        else:
            print("\nNo open ports found.")
            
        print("="*60)
        
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user")
        sys.exit(1)
    except socket.gaierror:
        print(f"[!] Error: Could not resolve hostname '{args.host}'")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()




