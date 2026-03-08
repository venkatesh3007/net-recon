"""NetRecon CLI interface."""

import asyncio
import json
import time
import sys
from typing import List, Optional

import click
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from .scanner import Scanner, SYNScanner
from .fingerprint import ServiceFingerprinter
from .cve_lookup import CVELookup
from .utils import parse_targets, parse_ports, validate_target_safety, format_duration

console = Console()

@click.group()
@click.version_option(version="1.0.0")
def main():
    """NetRecon — Fast network reconnaissance multi-tool.
    
    \b
    🚀 Fast async port scanning (TCP connect + SYN modes)
    🔍 Service fingerprinting with banner grabbing
    🛡️ CVE lookup against local vulnerability database
    🎨 Rich colored terminal output
    
    \b
    Examples:
      netrecon scan 192.168.1.1
      netrecon scan 192.168.1.0/24 --fingerprint --cve
      netrecon fingerprint 192.168.1.1 --ports 80,443,8080
      netrecon scan --self-test
    """
    pass

@main.command()
@click.argument('target', required=False)
@click.option('--ports', '-p', help='Comma-separated port list (e.g., 22,80,443)')
@click.option('--top-ports', type=click.Choice(['100', '1000']), help='Use top N ports')
@click.option('--fingerprint', '-f', is_flag=True, help='Enable service fingerprinting')
@click.option('--cve', is_flag=True, help='Enable CVE vulnerability lookup')
@click.option('--syn', is_flag=True, help='Use SYN scan (requires root)')
@click.option('--timeout', '-t', type=float, default=1.0, help='Connection timeout in seconds')
@click.option('--threads', type=int, default=100, help='Max concurrent connections')
@click.option('--output', '-o', help='Output file for JSON results')
@click.option('--show-closed', is_flag=True, help='Show closed ports in output')
@click.option('--show-filtered', is_flag=True, help='Show filtered ports in output')
@click.option('--self-test', is_flag=True, help='Run self-test on localhost')
def scan(target: Optional[str], ports: Optional[str], top_ports: Optional[str], 
         fingerprint: bool, cve: bool, syn: bool, timeout: float, 
         threads: int, output: Optional[str], show_closed: bool, show_filtered: bool, self_test: bool):
    """Fast port scanning with optional fingerprinting.
    
    TARGET can be:
    \b
    • Single IP: 192.168.1.1
    • CIDR range: 192.168.1.0/24
    • Multiple IPs: 192.168.1.1,10.0.0.1
    • Use --self-test for localhost testing
    """
    
    # Handle self-test
    if self_test:
        asyncio.run(_self_test(timeout, threads))
        return
    
    # Validate target is provided
    if not target:
        console.print("[red]Error: TARGET is required (or use --self-test)[/red]")
        sys.exit(1)
    
    asyncio.run(_scan_command(
        target, ports, top_ports, fingerprint, cve, syn, 
        timeout, threads, output, show_closed, show_filtered
    ))

@main.command()
@click.argument('target')
@click.option('--ports', '-p', help='Comma-separated port list (default: top 100)')
@click.option('--cve', is_flag=True, help='Enable CVE vulnerability lookup')
@click.option('--timeout', '-t', type=float, default=5.0, help='Connection timeout in seconds')
@click.option('--output', '-o', help='Output file for JSON results')
def fingerprint(target: str, ports: Optional[str], cve: bool, 
               timeout: float, output: Optional[str]):
    """Deep service analysis of a single host.
    
    Performs comprehensive service detection and banner grabbing
    on all open ports of the target host.
    """
    
    asyncio.run(_fingerprint_command(target, ports, cve, timeout, output))

async def _self_test(timeout: float, threads: int):
    """Run self-test functionality."""
    
    console.print(Panel.fit(
        "[bold cyan]NetRecon Self-Test[/bold cyan]\n"
        "Testing scanner functionality against localhost...",
        border_style="cyan"
    ))
    
    # Create scanner and run self-test
    scanner = Scanner(timeout=timeout, max_concurrent=threads)
    
    success = await scanner.self_test()
    
    if success:
        console.print("\n[green bold]✓ Self-test completed successfully![/green bold]")
        console.print("[green]NetRecon is ready for use.[/green]")
        sys.exit(0)
    else:
        console.print("\n[red bold]✗ Self-test failed![/red bold]")
        console.print("[red]Please check your network configuration.[/red]")
        sys.exit(1)

async def _scan_command(target: str, ports: Optional[str], top_ports: Optional[str],
                       fingerprint: bool, cve: bool, syn: bool, timeout: float,
                       threads: int, output: Optional[str], show_closed: bool, show_filtered: bool):
    """Execute scan command."""
    
    start_time = time.time()
    
    # Display banner
    console.print(Panel.fit(
        "[bold cyan]NetRecon Scanner[/bold cyan]\n"
        "Fast network reconnaissance with async port scanning",
        border_style="cyan"
    ))
    
    # Parse targets
    console.print(f"[cyan]Parsing targets...[/cyan]")
    targets = parse_targets(target)
    
    if not targets:
        console.print("[red]Error: No valid targets specified[/red]")
        sys.exit(1)
    
    # Validate targets
    is_safe, message = validate_target_safety(targets)
    if not is_safe:
        console.print(f"[red]Error: {message}[/red]")
        sys.exit(1)
    
    console.print(f"[green]✓[/green] Targets: {', '.join(targets)}")
    
    # Parse ports
    top_ports_int = int(top_ports) if top_ports else None
    port_list = parse_ports(ports, top_ports_int)
    console.print(f"[green]✓[/green] Ports: {len(port_list)} ports ({port_list[0]}-{port_list[-1]})")
    
    # Create appropriate scanner
    if syn:
        console.print("[yellow]Using SYN scan mode (requires root)[/yellow]")
        scanner = SYNScanner(timeout=timeout, max_concurrent=threads)
    else:
        scanner = Scanner(timeout=timeout, max_concurrent=threads)
    
    # Perform scan
    console.print(f"\n[cyan]Starting scan of {len(targets)} targets...[/cyan]")
    scan_results = await scanner.scan_targets(targets, port_list)
    
    # Display results
    scanner.display_results(scan_results, show_closed=show_closed, show_filtered=show_filtered)
    
    # Collect all open ports for fingerprinting
    all_open_results = []
    for host_result in scan_results.values():
        all_open_results.extend(host_result.open_ports)
    
    fingerprints = {}
    vulnerabilities = {}
    
    # Service fingerprinting
    if fingerprint and all_open_results:
        console.print(f"\n[cyan]Service fingerprinting enabled...[/cyan]")
        fingerprinter = ServiceFingerprinter(timeout=timeout)
        fingerprints = await fingerprinter.fingerprint_open_ports(all_open_results)
        
        # Update scan results with fingerprint info
        _update_scan_results_with_fingerprints(scan_results, fingerprints)
    
    # CVE lookup
    if cve and fingerprints:
        console.print(f"\n[cyan]CVE vulnerability lookup enabled...[/cyan]")
        cve_lookup = CVELookup()
        vulnerabilities = await cve_lookup.scan_for_vulnerabilities(fingerprints)
        
        if vulnerabilities:
            cve_lookup.display_vulnerabilities(vulnerabilities)
    
    # Output results
    total_time = time.time() - start_time
    _display_scan_summary(scan_results, len(port_list), total_time, len(fingerprints), len(vulnerabilities))
    
    # Export to JSON if requested
    if output:
        _export_json(scan_results, fingerprints, vulnerabilities, output)

async def _fingerprint_command(target: str, ports: Optional[str], cve: bool,
                              timeout: float, output: Optional[str]):
    """Execute fingerprint command."""
    
    start_time = time.time()
    
    # Display banner
    console.print(Panel.fit(
        "[bold cyan]NetRecon Fingerprinting[/bold cyan]\n"
        "Deep service analysis and banner grabbing",
        border_style="cyan"
    ))
    
    # Parse single target
    targets = parse_targets(target)
    if len(targets) != 1:
        console.print("[red]Error: Fingerprint command accepts only one target[/red]")
        sys.exit(1)
    
    target_host = targets[0]
    
    # Validate target
    is_safe, message = validate_target_safety([target_host])
    if not is_safe:
        console.print(f"[red]Error: {message}[/red]")
        sys.exit(1)
    
    console.print(f"[green]✓[/green] Target: {target_host}")
    
    # Parse ports
    port_list = parse_ports(ports, 100)  # Default to top 100
    console.print(f"[green]✓[/green] Ports: {len(port_list)} ports")
    
    # First, do a quick scan to find open ports
    console.print(f"\n[cyan]Scanning for open ports...[/cyan]")
    scanner = Scanner(timeout=1.0, max_concurrent=100)
    scan_results = await scanner.scan_targets([target_host], port_list, show_progress=True)
    
    if target_host not in scan_results:
        console.print("[red]Error: Scan failed[/red]")
        sys.exit(1)
    
    host_result = scan_results[target_host]
    if not host_result.open_ports:
        console.print("[yellow]No open ports found for fingerprinting[/yellow]")
        sys.exit(0)
    
    console.print(f"[green]✓[/green] Found {len(host_result.open_ports)} open ports")
    
    # Perform fingerprinting
    console.print(f"\n[cyan]Fingerprinting services...[/cyan]")
    fingerprinter = ServiceFingerprinter(timeout=timeout)
    fingerprints = await fingerprinter.fingerprint_open_ports(host_result.open_ports)
    
    # Display detailed results
    _display_fingerprint_results(target_host, fingerprints)
    
    # CVE lookup
    vulnerabilities = {}
    if cve and fingerprints:
        console.print(f"\n[cyan]CVE vulnerability lookup...[/cyan]")
        cve_lookup = CVELookup()
        vulnerabilities = await cve_lookup.scan_for_vulnerabilities(fingerprints)
        
        if vulnerabilities:
            cve_lookup.display_vulnerabilities(vulnerabilities)
    
    # Summary
    total_time = time.time() - start_time
    console.print(f"\n[green]✓[/green] Fingerprinting completed in {format_duration(total_time)}")
    
    # Export to JSON if requested
    if output:
        _export_fingerprint_json(target_host, fingerprints, vulnerabilities, output)

def _update_scan_results_with_fingerprints(scan_results, fingerprints):
    """Update scan results with fingerprint information."""
    for (host, port), service_info in fingerprints.items():
        if host in scan_results:
            for result in scan_results[host].open_ports:
                if result.port == port:
                    result.service = f"{service_info.product or service_info.name}"
                    if service_info.version:
                        result.service += f" {service_info.version}"
                    result.banner = service_info.banner

def _display_scan_summary(scan_results, total_ports, total_time, fingerprints_count, vulnerabilities_count):
    """Display scan summary statistics."""
    
    total_hosts = len(scan_results)
    total_open = sum(len(result.open_ports) for result in scan_results.values())
    
    console.print(f"\n[bold green]Scan Summary[/bold green]")
    console.print(f"[green]✓[/green] Scanned {total_hosts} hosts in {format_duration(total_time)}")
    console.print(f"[green]✓[/green] Found {total_open} open ports out of {total_ports} scanned per host")
    
    if fingerprints_count:
        console.print(f"[green]✓[/green] Fingerprinted {fingerprints_count} services")
    
    if vulnerabilities_count:
        console.print(f"[red]⚠[/red]  Found vulnerabilities on {vulnerabilities_count} services")

def _display_fingerprint_results(host, fingerprints):
    """Display detailed fingerprint results."""
    
    console.print(f"\n[bold cyan]Fingerprint Results for {host}[/bold cyan]")
    
    from rich.table import Table
    
    table = Table()
    table.add_column("Port", style="green", width=8)
    table.add_column("Service", style="cyan", width=15)
    table.add_column("Product", style="blue", width=20)
    table.add_column("Version", style="magenta", width=15)
    table.add_column("Confidence", style="dim", width=12)
    table.add_column("Banner", style="dim", width=40)
    
    for (_, port), service_info in sorted(fingerprints.items(), key=lambda x: x[0][1]):
        confidence_str = f"{service_info.confidence}%"
        banner = service_info.banner[:40] + "..." if service_info.banner and len(service_info.banner) > 40 else (service_info.banner or "")
        
        table.add_row(
            str(port),
            service_info.name,
            service_info.product or "",
            service_info.version or "",
            confidence_str,
            banner
        )
    
    console.print(table)

def _export_json(scan_results, fingerprints, vulnerabilities, filename):
    """Export scan results to JSON format."""
    
    export_data = {
        "scan_timestamp": time.time(),
        "netrecon_version": "1.0.0",
        "results": {}
    }
    
    for host, result in scan_results.items():
        host_data = {
            "scan_duration": result.scan_duration,
            "total_ports_scanned": result.total_ports_scanned,
            "open_ports": [],
            "closed_ports": len(result.closed_ports),
            "filtered_ports": len(result.filtered_ports)
        }
        
        for port_result in result.open_ports:
            port_data = {
                "port": port_result.port,
                "state": port_result.state,
                "service": port_result.service,
                "response_time": port_result.response_time
            }
            
            # Add fingerprint data if available
            if (host, port_result.port) in fingerprints:
                service_info = fingerprints[(host, port_result.port)]
                port_data["fingerprint"] = {
                    "name": service_info.name,
                    "product": service_info.product,
                    "version": service_info.version,
                    "confidence": service_info.confidence,
                    "banner": service_info.banner
                }
            
            # Add vulnerability data if available
            if (host, port_result.port) in vulnerabilities:
                cves = vulnerabilities[(host, port_result.port)]
                port_data["vulnerabilities"] = [
                    {
                        "cve_id": cve.cve_id,
                        "description": cve.description,
                        "severity": cve.severity,
                        "score": cve.score
                    } for cve in cves
                ]
            
            host_data["open_ports"].append(port_data)
        
        export_data["results"][host] = host_data
    
    with open(filename, 'w') as f:
        json.dump(export_data, f, indent=2)
    
    console.print(f"[green]✓[/green] Results exported to {filename}")

def _export_fingerprint_json(host, fingerprints, vulnerabilities, filename):
    """Export fingerprint results to JSON format."""
    
    export_data = {
        "scan_timestamp": time.time(),
        "netrecon_version": "1.0.0",
        "host": host,
        "services": {}
    }
    
    for (_, port), service_info in fingerprints.items():
        service_data = {
            "name": service_info.name,
            "product": service_info.product,
            "version": service_info.version,
            "confidence": service_info.confidence,
            "banner": service_info.banner
        }
        
        # Add vulnerability data if available
        if (host, port) in vulnerabilities:
            cves = vulnerabilities[(host, port)]
            service_data["vulnerabilities"] = [
                {
                    "cve_id": cve.cve_id,
                    "description": cve.description,
                    "severity": cve.severity,
                    "score": cve.score
                } for cve in cves
            ]
        
        export_data["services"][str(port)] = service_data
    
    with open(filename, 'w') as f:
        json.dump(export_data, f, indent=2)
    
    console.print(f"[green]✓[/green] Fingerprint results exported to {filename}")

if __name__ == "__main__":
    main()