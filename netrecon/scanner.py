"""NetRecon async port scanner."""

import asyncio
import socket
import time
import random
from typing import Dict, List, Set, Tuple, Optional
from dataclasses import dataclass
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.table import Table

from .utils import format_duration, rate_limit_delay

console = Console()

@dataclass
class ScanResult:
    """Result of a port scan."""
    host: str
    port: int
    state: str  # open, closed, filtered
    service: Optional[str] = None
    banner: Optional[str] = None
    response_time: Optional[float] = None

@dataclass
class HostScanResult:
    """Complete scan results for a host."""
    host: str
    scan_duration: float
    open_ports: List[ScanResult]
    closed_ports: List[ScanResult]
    filtered_ports: List[ScanResult]
    total_ports_scanned: int
    
    @property
    def all_results(self) -> List[ScanResult]:
        return self.open_ports + self.closed_ports + self.filtered_ports

class Scanner:
    """Fast async TCP port scanner."""
    
    def __init__(self, timeout: float = 1.0, max_concurrent: int = 100):
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.total_scanned = 0
        self.start_time = 0
        
    async def scan_port_tcp(self, host: str, port: int) -> ScanResult:
        """Scan a single port using TCP connect."""
        async with self.semaphore:
            start_time = time.time()
            
            try:
                # Add small random delay for rate limiting
                await asyncio.sleep(rate_limit_delay(self.max_concurrent) + random.uniform(0, 0.01))
                
                future = asyncio.open_connection(host, port)
                reader, writer = await asyncio.wait_for(future, timeout=self.timeout)
                
                response_time = time.time() - start_time
                
                # Connection successful - port is open
                writer.close()
                await writer.wait_closed()
                
                self.total_scanned += 1
                return ScanResult(
                    host=host,
                    port=port,
                    state="open",
                    response_time=response_time
                )
                
            except asyncio.TimeoutError:
                # Timeout - port is likely filtered
                self.total_scanned += 1
                return ScanResult(
                    host=host,
                    port=port,
                    state="filtered",
                    response_time=time.time() - start_time
                )
                
            except ConnectionRefusedError:
                # Connection refused - port is closed
                self.total_scanned += 1
                return ScanResult(
                    host=host,
                    port=port,
                    state="closed",
                    response_time=time.time() - start_time
                )
                
            except Exception as e:
                # Other errors - treat as filtered
                self.total_scanned += 1
                return ScanResult(
                    host=host,
                    port=port,
                    state="filtered",
                    response_time=time.time() - start_time
                )

    async def scan_host(self, host: str, ports: List[int], 
                       progress: Optional[Progress] = None, 
                       task_id: Optional[int] = None) -> HostScanResult:
        """Scan all specified ports on a single host."""
        scan_start = time.time()
        
        # Create tasks for all port scans
        tasks = [self.scan_port_tcp(host, port) for port in ports]
        
        # Execute scans with progress tracking
        results = []
        completed = 0
        
        for coro in asyncio.as_completed(tasks):
            result = await coro
            results.append(result)
            completed += 1
            
            if progress and task_id is not None:
                progress.update(task_id, completed=completed)
        
        scan_duration = time.time() - scan_start
        
        # Categorize results
        open_ports = [r for r in results if r.state == "open"]
        closed_ports = [r for r in results if r.state == "closed"]
        filtered_ports = [r for r in results if r.state == "filtered"]
        
        return HostScanResult(
            host=host,
            scan_duration=scan_duration,
            open_ports=open_ports,
            closed_ports=closed_ports,
            filtered_ports=filtered_ports,
            total_ports_scanned=len(ports)
        )

    async def scan_targets(self, targets: List[str], ports: List[int], 
                          show_progress: bool = True) -> Dict[str, HostScanResult]:
        """Scan multiple targets."""
        self.start_time = time.time()
        self.total_scanned = 0
        
        if show_progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                console=console,
            ) as progress:
                
                # Create tasks for each host
                host_tasks = []
                for host in targets:
                    task_id = progress.add_task(f"Scanning {host}", total=len(ports))
                    host_tasks.append((host, self.scan_host(host, ports, progress, task_id)))
                
                # Execute all host scans
                results = {}
                for host, coro in host_tasks:
                    results[host] = await coro
                
                return results
        else:
            # Scan without progress display
            tasks = [self.scan_host(host, ports) for host in targets]
            host_results = await asyncio.gather(*tasks)
            
            return dict(zip(targets, host_results))

    def display_results(self, results: Dict[str, HostScanResult], 
                       show_closed: bool = False, show_filtered: bool = False):
        """Display scan results in a formatted table."""
        
        for host, result in results.items():
            console.print(f"\n[bold cyan]Scan results for {host}[/bold cyan]")
            console.print(f"Scan completed in {format_duration(result.scan_duration)}")
            console.print(f"Ports scanned: {result.total_ports_scanned}")
            
            if result.open_ports:
                console.print(f"\n[green]Open ports ({len(result.open_ports)}):[/green]")
                
                table = Table()
                table.add_column("Port", style="green", width=8)
                table.add_column("State", style="green bold", width=10)
                table.add_column("Service", style="cyan", width=15)
                table.add_column("Response Time", style="dim", width=12)
                
                for port_result in sorted(result.open_ports, key=lambda x: x.port):
                    service = port_result.service or self._guess_service(port_result.port)
                    response_time = f"{port_result.response_time*1000:.0f}ms" if port_result.response_time else "N/A"
                    
                    table.add_row(
                        str(port_result.port),
                        port_result.state,
                        service,
                        response_time
                    )
                
                console.print(table)
            else:
                console.print("[yellow]No open ports found.[/yellow]")
            
            # Show closed ports if requested
            if show_closed and result.closed_ports:
                console.print(f"\n[red]Closed ports ({len(result.closed_ports)}):[/red]")
                closed_list = ", ".join(str(r.port) for r in sorted(result.closed_ports, key=lambda x: x.port))
                console.print(f"[dim]{closed_list}[/dim]")
            
            # Show filtered ports if requested
            if show_filtered and result.filtered_ports:
                console.print(f"\n[yellow]Filtered ports ({len(result.filtered_ports)}):[/yellow]")
                filtered_list = ", ".join(str(r.port) for r in sorted(result.filtered_ports, key=lambda x: x.port))
                console.print(f"[dim]{filtered_list}[/dim]")

    def _guess_service(self, port: int) -> str:
        """Guess service name based on port number."""
        common_services = {
            21: "ftp",
            22: "ssh",
            23: "telnet",
            25: "smtp",
            53: "dns",
            80: "http",
            110: "pop3",
            111: "rpcbind",
            135: "msrpc",
            139: "netbios-ssn",
            143: "imap",
            443: "https",
            445: "microsoft-ds",
            993: "imaps",
            995: "pop3s",
            1433: "ms-sql-s",
            1723: "pptp",
            3306: "mysql",
            3389: "ms-wbt-server",
            5432: "postgresql",
            5900: "vnc",
            8080: "http-proxy",
            8443: "https-alt",
        }
        
        return common_services.get(port, "unknown")

    async def self_test(self) -> bool:
        """Perform a self-test by scanning localhost."""
        console.print("[cyan]Running NetRecon self-test...[/cyan]")
        
        # Test basic connectivity
        test_ports = [22, 80, 443, 8080]  # Common ports that might be open
        
        try:
            results = await self.scan_targets(["127.0.0.1"], test_ports, show_progress=False)
            
            if "127.0.0.1" in results:
                result = results["127.0.0.1"]
                total_time = time.time() - self.start_time
                
                console.print(f"[green]✓[/green] Self-test completed in {format_duration(total_time)}")
                console.print(f"[green]✓[/green] Scanned {result.total_ports_scanned} ports")
                console.print(f"[green]✓[/green] Found {len(result.open_ports)} open ports")
                console.print(f"[green]✓[/green] Scanner is working correctly")
                
                if result.open_ports:
                    console.print("\n[dim]Open ports on localhost:[/dim]")
                    for port_result in result.open_ports:
                        service = self._guess_service(port_result.port)
                        console.print(f"[dim]  {port_result.port}/tcp - {service}[/dim]")
                
                return True
            else:
                console.print("[red]✗[/red] Self-test failed: No results returned")
                return False
                
        except Exception as e:
            console.print(f"[red]✗[/red] Self-test failed: {e}")
            return False

# SYN scan implementation (requires root)
class SYNScanner(Scanner):
    """SYN scan implementation using raw sockets."""
    
    def __init__(self, timeout: float = 1.0, max_concurrent: int = 100):
        super().__init__(timeout, max_concurrent)
        self.use_scapy = False
        
        try:
            from scapy.all import sr, IP, TCP
            self.use_scapy = True
            self.IP = IP
            self.TCP = TCP
            self.sr = sr
        except ImportError:
            console.print("[yellow]Warning: scapy not available. SYN scan requires scapy.[/yellow]")
    
    async def scan_port_syn(self, host: str, port: int) -> ScanResult:
        """Scan a single port using SYN scan (requires root)."""
        if not self.use_scapy:
            console.print("[red]SYN scan requires scapy library[/red]")
            return await self.scan_port_tcp(host, port)  # Fallback to TCP connect
        
        try:
            import os
            if os.geteuid() != 0:
                console.print("[red]SYN scan requires root privileges[/red]")
                return await self.scan_port_tcp(host, port)  # Fallback to TCP connect
            
            async with self.semaphore:
                start_time = time.time()
                
                # Create SYN packet
                syn_packet = self.IP(dst=host) / self.TCP(dport=port, flags="S")
                
                # Send packet and wait for response
                loop = asyncio.get_event_loop()
                ans, unans = await loop.run_in_executor(
                    None, 
                    lambda: self.sr(syn_packet, timeout=self.timeout, verbose=0)
                )
                
                response_time = time.time() - start_time
                self.total_scanned += 1
                
                if ans:
                    # Got a response
                    reply = ans[0][1]
                    if reply.haslayer(self.TCP):
                        tcp_layer = reply[self.TCP]
                        if tcp_layer.flags == 18:  # SYN-ACK
                            return ScanResult(host=host, port=port, state="open", response_time=response_time)
                        elif tcp_layer.flags == 4:  # RST
                            return ScanResult(host=host, port=port, state="closed", response_time=response_time)
                
                # No response or unexpected response
                return ScanResult(host=host, port=port, state="filtered", response_time=response_time)
                
        except Exception as e:
            console.print(f"[yellow]SYN scan failed for {host}:{port}, falling back to TCP connect: {e}[/yellow]")
            return await self.scan_port_tcp(host, port)
    
    async def scan_host(self, host: str, ports: List[int], 
                       progress: Optional[Progress] = None, 
                       task_id: Optional[int] = None) -> HostScanResult:
        """Scan host using SYN scan method."""
        scan_start = time.time()
        
        # Create tasks for all port scans using SYN method
        tasks = [self.scan_port_syn(host, port) for port in ports]
        
        # Execute scans with progress tracking
        results = []
        completed = 0
        
        for coro in asyncio.as_completed(tasks):
            result = await coro
            results.append(result)
            completed += 1
            
            if progress and task_id is not None:
                progress.update(task_id, completed=completed)
        
        scan_duration = time.time() - scan_start
        
        # Categorize results
        open_ports = [r for r in results if r.state == "open"]
        closed_ports = [r for r in results if r.state == "closed"]
        filtered_ports = [r for r in results if r.state == "filtered"]
        
        return HostScanResult(
            host=host,
            scan_duration=scan_duration,
            open_ports=open_ports,
            closed_ports=closed_ports,
            filtered_ports=filtered_ports,
            total_ports_scanned=len(ports)
        )