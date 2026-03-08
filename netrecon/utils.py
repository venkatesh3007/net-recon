"""NetRecon utility functions."""

import ipaddress
import re
from typing import List, Set, Tuple, Union
from rich.console import Console
from rich.text import Text

console = Console()

# Top port lists based on nmap data
TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 993, 995, 1723, 3306, 3389, 5900, 8080,
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157
][:100]

TOP_1000_PORTS = list(range(1, 1001))  # Simplified for now, should be nmap's actual top 1000

def parse_targets(target_str: str) -> List[str]:
    """Parse target specification into list of IP addresses."""
    targets = []
    
    if target_str == "--self-test":
        return ["127.0.0.1"]
    
    # Split by comma for multiple targets
    target_parts = [part.strip() for part in target_str.split(",")]
    
    for part in target_parts:
        if "/" in part:
            # CIDR notation
            try:
                network = ipaddress.ip_network(part, strict=False)
                targets.extend([str(ip) for ip in network.hosts()])
            except ValueError as e:
                console.print(f"[red]Invalid CIDR range: {part} - {e}[/red]")
                continue
        else:
            # Single IP
            try:
                # Validate IP address
                ipaddress.ip_address(part)
                targets.append(part)
            except ValueError as e:
                console.print(f"[red]Invalid IP address: {part} - {e}[/red]")
                continue
    
    return targets

def parse_ports(ports_str: str = None, top_ports: int = None) -> List[int]:
    """Parse port specification into list of ports."""
    if top_ports:
        if top_ports == 100:
            return TOP_100_PORTS
        elif top_ports == 1000:
            return TOP_1000_PORTS
        else:
            # Custom top N ports from our top 1000 list
            return TOP_1000_PORTS[:min(top_ports, 1000)]
    
    if ports_str:
        ports = []
        for part in ports_str.split(","):
            part = part.strip()
            if "-" in part:
                # Port range
                try:
                    start, end = map(int, part.split("-"))
                    ports.extend(range(start, end + 1))
                except ValueError:
                    console.print(f"[red]Invalid port range: {part}[/red]")
                    continue
            else:
                # Single port
                try:
                    ports.append(int(part))
                except ValueError:
                    console.print(f"[red]Invalid port: {part}[/red]")
                    continue
        return sorted(list(set(ports)))  # Remove duplicates and sort
    
    # Default to top 100 ports
    return TOP_100_PORTS

def format_duration(seconds: float) -> str:
    """Format duration in human-readable format."""
    if seconds < 1:
        return f"{seconds*1000:.0f}ms"
    elif seconds < 60:
        return f"{seconds:.1f}s"
    else:
        minutes = int(seconds // 60)
        secs = seconds % 60
        return f"{minutes}m{secs:.1f}s"

def format_port_state(port: int, state: str, service: str = None) -> Text:
    """Format port state with colors."""
    text = Text()
    
    port_text = f"{port:5d}"
    if state == "open":
        text.append(port_text, style="green")
        text.append("/tcp", style="dim")
        text.append(f" {state:8s}", style="green bold")
    elif state == "closed":
        text.append(port_text, style="red")
        text.append("/tcp", style="dim")
        text.append(f" {state:8s}", style="red")
    else:  # filtered, unknown
        text.append(port_text, style="yellow")
        text.append("/tcp", style="dim")
        text.append(f" {state:8s}", style="yellow")
    
    if service:
        text.append(f" {service}", style="cyan")
    
    return text

def format_banner(banner: str, max_length: int = 80) -> str:
    """Format service banner for display."""
    if not banner:
        return ""
    
    # Clean up banner
    cleaned = re.sub(r'[\r\n\x00-\x1f\x7f-\x9f]', ' ', banner).strip()
    
    # Truncate if too long
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length-3] + "..."
    
    return cleaned

def format_cve_severity(severity: str) -> Text:
    """Format CVE severity with colors."""
    text = Text(severity.upper())
    
    if severity.lower() in ["critical"]:
        text.stylize("red bold")
    elif severity.lower() in ["high"]:
        text.stylize("red")
    elif severity.lower() in ["medium"]:
        text.stylize("yellow")
    elif severity.lower() in ["low"]:
        text.stylize("green")
    else:
        text.stylize("dim")
    
    return text

def validate_target_safety(targets: List[str]) -> Tuple[bool, str]:
    """Validate that targets are safe for scanning."""
    if not targets:
        return False, "No targets specified"
    
    # Check for dangerous patterns
    for target in targets:
        try:
            ip = ipaddress.ip_address(target)
            
            # Block scanning of certain sensitive networks
            if ip.is_multicast:
                return False, f"Multicast address not allowed: {target}"
            if ip.is_reserved:
                return False, f"Reserved address not allowed: {target}"
            
            # Allow localhost and private networks for testing
            if not (ip.is_private or ip.is_loopback):
                console.print(f"[yellow]Warning: Scanning public IP {target}. Ensure you have permission.[/yellow]")
                
        except ValueError:
            return False, f"Invalid IP address: {target}"
    
    return True, "Targets validated"

def rate_limit_delay(concurrent_scans: int) -> float:
    """Calculate rate limiting delay based on concurrent scans."""
    # Adaptive rate limiting
    if concurrent_scans > 500:
        return 0.1  # 100ms delay for very high concurrency
    elif concurrent_scans > 100:
        return 0.05  # 50ms delay for high concurrency
    else:
        return 0.01  # 10ms delay for normal concurrency