"""NetRecon service fingerprinting and banner grabbing."""

import asyncio
import re
import socket
import ssl
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from rich.console import Console

from .scanner import ScanResult

console = Console()

@dataclass
class ServiceInfo:
    """Detected service information."""
    name: str
    version: Optional[str] = None
    product: Optional[str] = None
    operating_system: Optional[str] = None
    confidence: int = 0  # 0-100
    banner: Optional[str] = None
    ssl_info: Optional[Dict] = None

class ServiceFingerprinter:
    """Service detection and banner grabbing."""
    
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        
    async def fingerprint_service(self, host: str, port: int, 
                                 existing_result: Optional[ScanResult] = None) -> ServiceInfo:
        """Fingerprint a service on a specific port."""
        
        # Try different probes based on port
        probes = self._get_probes_for_port(port)
        
        best_service = None
        best_confidence = 0
        
        for probe_name, probe_data in probes:
            try:
                service_info = await self._probe_service(host, port, probe_name, probe_data)
                if service_info and service_info.confidence > best_confidence:
                    best_service = service_info
                    best_confidence = service_info.confidence
                    
            except Exception as e:
                continue  # Try next probe
        
        # If no probe worked, try generic TCP banner grab
        if not best_service or best_confidence < 50:
            generic_service = await self._generic_banner_grab(host, port)
            if generic_service and generic_service.confidence > best_confidence:
                best_service = generic_service
        
        return best_service or ServiceInfo(
            name=self._guess_service_by_port(port),
            confidence=10
        )
    
    def _get_probes_for_port(self, port: int) -> List[Tuple[str, Dict]]:
        """Get appropriate probes for a given port."""
        probes = []
        
        # HTTP(S) probes
        if port in [80, 8080, 8000, 8008, 8081, 8443, 443, 9000, 3000]:
            probes.append(("http", {
                "request": b"GET / HTTP/1.1\r\nHost: %HOST%\r\nUser-Agent: NetRecon/1.0\r\nConnection: close\r\n\r\n",
                "ssl": port in [443, 8443]
            }))
        
        # SSH probe
        if port in [22, 2222]:
            probes.append(("ssh", {
                "request": None,  # Just connect and read banner
                "ssl": False
            }))
        
        # SMTP probe
        if port in [25, 465, 587]:
            probes.append(("smtp", {
                "request": b"EHLO netrecon.local\r\n",
                "ssl": port == 465
            }))
        
        # FTP probe
        if port in [21, 2121]:
            probes.append(("ftp", {
                "request": None,  # Just read banner
                "ssl": False
            }))
        
        # Telnet probe
        if port == 23:
            probes.append(("telnet", {
                "request": None,
                "ssl": False
            }))
        
        # MySQL probe
        if port == 3306:
            probes.append(("mysql", {
                "request": None,
                "ssl": False
            }))
        
        # PostgreSQL probe
        if port == 5432:
            probes.append(("postgresql", {
                "request": None,
                "ssl": False
            }))
        
        # Generic TCP probe for any port
        probes.append(("tcp", {
            "request": None,
            "ssl": False
        }))
        
        return probes
    
    async def _probe_service(self, host: str, port: int, probe_name: str, 
                           probe_data: Dict) -> Optional[ServiceInfo]:
        """Execute a specific service probe."""
        
        try:
            # Setup connection
            if probe_data.get("ssl", False):
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port, ssl=context),
                    timeout=self.timeout
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port),
                    timeout=self.timeout
                )
            
            # Send probe request if specified
            request = probe_data.get("request")
            if request:
                if b"%HOST%" in request:
                    request = request.replace(b"%HOST%", host.encode())
                writer.write(request)
                await writer.drain()
            
            # Read response
            banner = await asyncio.wait_for(reader.read(4096), timeout=self.timeout)
            
            writer.close()
            await writer.wait_closed()
            
            # Parse response based on probe type
            return self._parse_response(probe_name, banner, probe_data.get("ssl", False))
            
        except Exception as e:
            return None
    
    async def _generic_banner_grab(self, host: str, port: int) -> Optional[ServiceInfo]:
        """Generic TCP banner grabbing."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.timeout
            )
            
            # Try to read initial banner
            banner = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            
            writer.close()
            await writer.wait_closed()
            
            if banner:
                return self._parse_generic_banner(banner)
            
        except Exception:
            pass
        
        return None
    
    def _parse_response(self, probe_name: str, response: bytes, ssl_used: bool) -> Optional[ServiceInfo]:
        """Parse service response based on probe type."""
        
        if not response:
            return None
        
        try:
            response_str = response.decode('utf-8', errors='ignore')
        except:
            response_str = str(response)
        
        if probe_name == "http":
            return self._parse_http_response(response_str, ssl_used)
        elif probe_name == "ssh":
            return self._parse_ssh_response(response_str)
        elif probe_name == "smtp":
            return self._parse_smtp_response(response_str)
        elif probe_name == "ftp":
            return self._parse_ftp_response(response_str)
        elif probe_name == "mysql":
            return self._parse_mysql_response(response)
        elif probe_name == "postgresql":
            return self._parse_postgresql_response(response_str)
        else:
            return self._parse_generic_banner(response)
    
    def _parse_http_response(self, response: str, ssl_used: bool) -> ServiceInfo:
        """Parse HTTP response headers."""
        lines = response.split('\n')
        
        service_name = "https" if ssl_used else "http"
        product = None
        version = None
        banner = response[:200].strip()
        confidence = 80
        
        # Extract Server header
        for line in lines:
            if line.lower().startswith('server:'):
                server_header = line.split(':', 1)[1].strip()
                
                # Parse common server signatures
                if 'apache' in server_header.lower():
                    product = 'Apache'
                    version_match = re.search(r'apache/([^\s]+)', server_header.lower())
                    if version_match:
                        version = version_match.group(1)
                        confidence = 95
                elif 'nginx' in server_header.lower():
                    product = 'nginx'
                    version_match = re.search(r'nginx/([^\s]+)', server_header.lower())
                    if version_match:
                        version = version_match.group(1)
                        confidence = 95
                elif 'iis' in server_header.lower():
                    product = 'Microsoft IIS'
                    version_match = re.search(r'iis/([^\s]+)', server_header.lower())
                    if version_match:
                        version = version_match.group(1)
                        confidence = 95
                else:
                    product = server_header
                    confidence = 70
                
                break
        
        return ServiceInfo(
            name=service_name,
            product=product,
            version=version,
            banner=banner,
            confidence=confidence
        )
    
    def _parse_ssh_response(self, response: str) -> ServiceInfo:
        """Parse SSH banner."""
        lines = response.strip().split('\n')
        if lines and lines[0].startswith('SSH-'):
            ssh_banner = lines[0].strip()
            
            # Parse SSH version and implementation
            parts = ssh_banner.split('-')
            if len(parts) >= 3:
                version = parts[1]
                implementation = '-'.join(parts[2:])
                
                return ServiceInfo(
                    name="ssh",
                    version=version,
                    product=implementation,
                    banner=ssh_banner,
                    confidence=95
                )
        
        return ServiceInfo(name="ssh", banner=response[:100], confidence=50)
    
    def _parse_smtp_response(self, response: str) -> ServiceInfo:
        """Parse SMTP response."""
        lines = response.strip().split('\n')
        if lines:
            first_line = lines[0].strip()
            
            if first_line.startswith('220'):
                # SMTP greeting
                greeting = first_line[4:] if len(first_line) > 4 else first_line
                
                product = None
                version = None
                
                # Parse common SMTP servers
                if 'postfix' in greeting.lower():
                    product = 'Postfix'
                elif 'sendmail' in greeting.lower():
                    product = 'Sendmail'
                elif 'exim' in greeting.lower():
                    product = 'Exim'
                elif 'microsoft' in greeting.lower() or 'exchange' in greeting.lower():
                    product = 'Microsoft Exchange'
                
                return ServiceInfo(
                    name="smtp",
                    product=product,
                    version=version,
                    banner=greeting,
                    confidence=85
                )
        
        return ServiceInfo(name="smtp", banner=response[:100], confidence=50)
    
    def _parse_ftp_response(self, response: str) -> ServiceInfo:
        """Parse FTP banner."""
        lines = response.strip().split('\n')
        if lines:
            first_line = lines[0].strip()
            
            if first_line.startswith('220'):
                banner = first_line[4:] if len(first_line) > 4 else first_line
                
                product = None
                version = None
                
                # Parse common FTP servers
                if 'vsftpd' in banner.lower():
                    product = 'vsftpd'
                    version_match = re.search(r'vsftpd\s*([^\s\)]+)', banner.lower())
                    if version_match:
                        version = version_match.group(1)
                elif 'proftpd' in banner.lower():
                    product = 'ProFTPD'
                    version_match = re.search(r'proftpd\s*([^\s\)]+)', banner.lower())
                    if version_match:
                        version = version_match.group(1)
                elif 'filezilla' in banner.lower():
                    product = 'FileZilla Server'
                
                return ServiceInfo(
                    name="ftp",
                    product=product,
                    version=version,
                    banner=banner,
                    confidence=85
                )
        
        return ServiceInfo(name="ftp", banner=response[:100], confidence=50)
    
    def _parse_mysql_response(self, response: bytes) -> ServiceInfo:
        """Parse MySQL handshake packet."""
        if len(response) < 10:
            return ServiceInfo(name="mysql", confidence=30)
        
        try:
            # MySQL initial handshake packet starts with packet length + packet number + protocol version
            if len(response) > 5:
                protocol_version = response[4]
                if protocol_version == 10:  # MySQL protocol version 10
                    # Try to extract version string
                    null_pos = response.find(b'\x00', 5)
                    if null_pos > 5:
                        version_str = response[5:null_pos].decode('utf-8', errors='ignore')
                        
                        return ServiceInfo(
                            name="mysql",
                            product="MySQL",
                            version=version_str,
                            banner=f"MySQL {version_str}",
                            confidence=90
                        )
        except Exception:
            pass
        
        return ServiceInfo(name="mysql", confidence=50)
    
    def _parse_postgresql_response(self, response: str) -> ServiceInfo:
        """Parse PostgreSQL response."""
        # PostgreSQL doesn't send a banner by default, but we can detect it
        if 'postgresql' in response.lower() or len(response) == 0:
            return ServiceInfo(
                name="postgresql",
                product="PostgreSQL",
                confidence=60
            )
        
        return ServiceInfo(name="postgresql", confidence=30)
    
    def _parse_generic_banner(self, response: bytes) -> Optional[ServiceInfo]:
        """Parse generic banner for service detection."""
        try:
            response_str = response.decode('utf-8', errors='ignore')
        except:
            return None
        
        if not response_str.strip():
            return None
        
        response_lower = response_str.lower()
        
        # Check for common service signatures
        if any(x in response_lower for x in ['http/', 'server:', 'content-type:']):
            return ServiceInfo(name="http", banner=response_str[:100], confidence=60)
        elif response_str.startswith('SSH-'):
            return self._parse_ssh_response(response_str)
        elif '220' in response_str and any(x in response_lower for x in ['smtp', 'mail', 'postfix', 'sendmail']):
            return ServiceInfo(name="smtp", banner=response_str[:100], confidence=70)
        elif '220' in response_str and any(x in response_lower for x in ['ftp', 'file']):
            return ServiceInfo(name="ftp", banner=response_str[:100], confidence=70)
        elif any(x in response_lower for x in ['mysql', 'mariadb']):
            return ServiceInfo(name="mysql", banner=response_str[:100], confidence=70)
        elif 'postgresql' in response_lower:
            return ServiceInfo(name="postgresql", banner=response_str[:100], confidence=70)
        else:
            return ServiceInfo(name="unknown", banner=response_str[:100], confidence=20)
    
    def _guess_service_by_port(self, port: int) -> str:
        """Guess service name based on port number."""
        common_services = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
            80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
            143: "imap", 443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s",
            1433: "ms-sql-s", 1723: "pptp", 3306: "mysql", 3389: "ms-wbt-server",
            5432: "postgresql", 5900: "vnc", 8080: "http-proxy", 8443: "https-alt",
        }
        
        return common_services.get(port, "unknown")
    
    async def fingerprint_open_ports(self, scan_results: List[ScanResult]) -> Dict[Tuple[str, int], ServiceInfo]:
        """Fingerprint all open ports from scan results."""
        fingerprint_tasks = []
        
        for result in scan_results:
            if result.state == "open":
                task = self.fingerprint_service(result.host, result.port, result)
                fingerprint_tasks.append(((result.host, result.port), task))
        
        fingerprints = {}
        
        console.print(f"[cyan]Fingerprinting {len(fingerprint_tasks)} open ports...[/cyan]")
        
        for (host, port), task in fingerprint_tasks:
            try:
                service_info = await task
                fingerprints[(host, port)] = service_info
                
                if service_info.product and service_info.version:
                    console.print(f"[green]✓[/green] {host}:{port} - {service_info.product} {service_info.version}")
                elif service_info.product:
                    console.print(f"[green]✓[/green] {host}:{port} - {service_info.product}")
                else:
                    console.print(f"[dim]?[/dim] {host}:{port} - {service_info.name}")
                    
            except Exception as e:
                console.print(f"[red]✗[/red] {host}:{port} - Fingerprinting failed: {e}")
        
        return fingerprints