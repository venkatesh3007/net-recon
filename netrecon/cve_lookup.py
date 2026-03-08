"""NetRecon CVE lookup and vulnerability matching."""

import json
import os
import re
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from rich.console import Console
from rich.table import Table

from .fingerprint import ServiceInfo

console = Console()

@dataclass
class CVEInfo:
    """CVE vulnerability information."""
    cve_id: str
    description: str
    severity: str  # critical, high, medium, low
    score: float  # CVSS score
    affected_products: List[str]
    affected_versions: List[str]
    published_date: str
    references: List[str]

class CVELookup:
    """CVE database lookup and matching."""
    
    def __init__(self):
        self.cve_database: Dict[str, List[CVEInfo]] = {}
        self.loaded = False
        
    async def load_database(self):
        """Load CVE database from local JSON file."""
        if self.loaded:
            return
            
        try:
            # Get the data directory path
            current_dir = os.path.dirname(os.path.abspath(__file__))
            cve_file = os.path.join(current_dir, "data", "cves.json")
            
            if not os.path.exists(cve_file):
                console.print(f"[yellow]Warning: CVE database not found at {cve_file}[/yellow]")
                await self._create_sample_database(cve_file)
            
            with open(cve_file, 'r') as f:
                data = json.load(f)
                
            # Parse CVE data into our structure
            for product_name, cves in data.items():
                self.cve_database[product_name.lower()] = []
                
                for cve_data in cves:
                    cve_info = CVEInfo(
                        cve_id=cve_data.get("cve_id", ""),
                        description=cve_data.get("description", ""),
                        severity=cve_data.get("severity", "medium"),
                        score=cve_data.get("score", 0.0),
                        affected_products=cve_data.get("affected_products", []),
                        affected_versions=cve_data.get("affected_versions", []),
                        published_date=cve_data.get("published_date", ""),
                        references=cve_data.get("references", [])
                    )
                    self.cve_database[product_name.lower()].append(cve_info)
            
            self.loaded = True
            console.print(f"[green]✓[/green] Loaded CVE database with {len(self.cve_database)} products")
            
        except Exception as e:
            console.print(f"[red]Error loading CVE database: {e}[/red]")
            self.cve_database = {}
    
    async def _create_sample_database(self, cve_file: str):
        """Create a sample CVE database with common vulnerabilities."""
        
        # Ensure data directory exists
        os.makedirs(os.path.dirname(cve_file), exist_ok=True)
        
        sample_data = {
            "apache": [
                {
                    "cve_id": "CVE-2021-44228",
                    "description": "Apache Log4j2 Remote Code Execution (Log4Shell)",
                    "severity": "critical",
                    "score": 10.0,
                    "affected_products": ["apache", "log4j"],
                    "affected_versions": ["2.0-beta9", "2.14.1"],
                    "published_date": "2021-12-10",
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]
                },
                {
                    "cve_id": "CVE-2021-26084",
                    "description": "Atlassian Confluence OGNL injection",
                    "severity": "critical",
                    "score": 9.8,
                    "affected_products": ["apache"],
                    "affected_versions": ["2.4.0", "2.4.48"],
                    "published_date": "2021-08-25",
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-26084"]
                }
            ],
            "nginx": [
                {
                    "cve_id": "CVE-2021-23017",
                    "description": "nginx resolver off-by-one heap write",
                    "severity": "high",
                    "score": 8.1,
                    "affected_products": ["nginx"],
                    "affected_versions": ["0.6.18", "1.20.0"],
                    "published_date": "2021-05-25",
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-23017"]
                }
            ],
            "openssh": [
                {
                    "cve_id": "CVE-2020-14145",
                    "description": "OpenSSH observable discrepancy leading to an information leak",
                    "severity": "medium",
                    "score": 5.9,
                    "affected_products": ["openssh"],
                    "affected_versions": ["1.2.2", "8.3p1"],
                    "published_date": "2020-06-29",
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2020-14145"]
                }
            ],
            "mysql": [
                {
                    "cve_id": "CVE-2021-2471",
                    "description": "MySQL Server information disclosure vulnerability",
                    "severity": "medium",
                    "score": 4.4,
                    "affected_products": ["mysql"],
                    "affected_versions": ["8.0.26", "8.0.27"],
                    "published_date": "2021-10-20",
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-2471"]
                }
            ],
            "postgresql": [
                {
                    "cve_id": "CVE-2021-32027",
                    "description": "PostgreSQL buffer overrun from integer overflow",
                    "severity": "high",
                    "score": 8.8,
                    "affected_products": ["postgresql"],
                    "affected_versions": ["11.0", "13.2"],
                    "published_date": "2021-05-13",
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-32027"]
                }
            ],
            "microsoft-iis": [
                {
                    "cve_id": "CVE-2021-31207",
                    "description": "Microsoft IIS Server elevation of privilege vulnerability",
                    "severity": "high",
                    "score": 7.8,
                    "affected_products": ["microsoft-iis", "iis"],
                    "affected_versions": ["7.5", "10.0"],
                    "published_date": "2021-06-08",
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-31207"]
                }
            ],
            "vsftpd": [
                {
                    "cve_id": "CVE-2011-2523",
                    "description": "vsftpd 2.3.4 backdoor command execution",
                    "severity": "critical",
                    "score": 10.0,
                    "affected_products": ["vsftpd"],
                    "affected_versions": ["2.3.4"],
                    "published_date": "2011-07-03",
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2011-2523"]
                }
            ],
            "proftpd": [
                {
                    "cve_id": "CVE-2020-9272",
                    "description": "ProFTPD mod_copy arbitrary file read/write",
                    "severity": "critical",
                    "score": 9.8,
                    "affected_products": ["proftpd"],
                    "affected_versions": ["1.3.5", "1.3.6c"],
                    "published_date": "2020-02-20",
                    "references": ["https://nvd.nist.gov/vuln/detail/CVE-2020-9272"]
                }
            ]
        }
        
        with open(cve_file, 'w') as f:
            json.dump(sample_data, f, indent=2)
        
        console.print(f"[green]✓[/green] Created sample CVE database at {cve_file}")
    
    async def lookup_vulnerabilities(self, service_info: ServiceInfo) -> List[CVEInfo]:
        """Look up CVEs for a detected service."""
        if not self.loaded:
            await self.load_database()
        
        vulnerabilities = []
        
        if not service_info.product:
            return vulnerabilities
        
        # Normalize product name for lookup
        product_key = service_info.product.lower().replace(' ', '-')
        
        # Try different product name variations
        search_keys = [
            product_key,
            service_info.name.lower(),
            service_info.product.lower().split()[0] if ' ' in service_info.product else service_info.product.lower()
        ]
        
        for key in search_keys:
            if key in self.cve_database:
                product_cves = self.cve_database[key]
                
                for cve in product_cves:
                    # Check if version is affected (if we have version info)
                    if service_info.version:
                        if self._is_version_affected(service_info.version, cve.affected_versions):
                            vulnerabilities.append(cve)
                    else:
                        # No version info, include all CVEs for this product
                        vulnerabilities.append(cve)
                
                break  # Found matching product, stop searching
        
        return vulnerabilities
    
    def _is_version_affected(self, detected_version: str, affected_versions: List[str]) -> bool:
        """Check if detected version is in the affected version range."""
        if not affected_versions or not detected_version:
            return True  # Assume affected if no version info
        
        # Simple version matching - could be enhanced with proper semver parsing
        detected_clean = self._clean_version(detected_version)
        
        for affected_range in affected_versions:
            if self._version_in_range(detected_clean, affected_range):
                return True
        
        return False
    
    def _clean_version(self, version: str) -> str:
        """Clean and normalize version string."""
        # Remove common prefixes and suffixes
        cleaned = re.sub(r'^[v]?', '', version.lower())
        cleaned = re.sub(r'[^0-9.].*$', '', cleaned)
        return cleaned
    
    def _version_in_range(self, version: str, range_spec: str) -> bool:
        """Check if version falls within a range specification."""
        # Simple implementation - just check for exact match or prefix match
        # In production, you'd want proper semver comparison
        
        if range_spec == version:
            return True
        
        # Check if it's a range like "1.0.0-1.2.3"
        if '-' in range_spec and range_spec.count('-') == 1:
            start_ver, end_ver = range_spec.split('-')
            # Simple string comparison (not semantically correct, but good enough for demo)
            return start_ver <= version <= end_ver
        
        # Check prefix match
        if version.startswith(range_spec.rstrip('.')):
            return True
        
        return False
    
    async def scan_for_vulnerabilities(self, fingerprints: Dict[Tuple[str, int], ServiceInfo]) -> Dict[Tuple[str, int], List[CVEInfo]]:
        """Scan fingerprinted services for vulnerabilities."""
        
        console.print("[cyan]Looking up CVE vulnerabilities...[/cyan]")
        
        vulnerabilities = {}
        
        for (host, port), service_info in fingerprints.items():
            cves = await self.lookup_vulnerabilities(service_info)
            if cves:
                vulnerabilities[(host, port)] = cves
                
                # Count by severity
                critical = sum(1 for cve in cves if cve.severity == "critical")
                high = sum(1 for cve in cves if cve.severity == "high")
                medium = sum(1 for cve in cves if cve.severity == "medium")
                low = sum(1 for cve in cves if cve.severity == "low")
                
                severity_parts = []
                if critical: severity_parts.append(f"[red bold]{critical} critical[/red bold]")
                if high: severity_parts.append(f"[red]{high} high[/red]")
                if medium: severity_parts.append(f"[yellow]{medium} medium[/yellow]")
                if low: severity_parts.append(f"[green]{low} low[/green]")
                
                severity_str = ", ".join(severity_parts) if severity_parts else "none"
                
                console.print(f"[red]⚠[/red]  {host}:{port} - {service_info.product or service_info.name} - {severity_str}")
            else:
                console.print(f"[green]✓[/green] {host}:{port} - {service_info.product or service_info.name} - No known vulnerabilities")
        
        return vulnerabilities
    
    def display_vulnerabilities(self, vulnerabilities: Dict[Tuple[str, int], List[CVEInfo]]):
        """Display vulnerability report in a formatted table."""
        
        if not vulnerabilities:
            console.print("[green]🎉 No vulnerabilities found![/green]")
            return
        
        console.print(f"\n[red bold]⚠ Vulnerability Report[/red bold]")
        console.print(f"Found vulnerabilities on {len(vulnerabilities)} services:")
        
        for (host, port), cves in vulnerabilities.items():
            console.print(f"\n[cyan bold]{host}:{port}[/cyan bold]")
            
            table = Table()
            table.add_column("CVE ID", style="red bold", width=15)
            table.add_column("Severity", width=10)
            table.add_column("Score", width=6)
            table.add_column("Description", width=60)
            
            # Sort by severity (critical first)
            severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            sorted_cves = sorted(cves, key=lambda x: (severity_order.get(x.severity, 4), -x.score))
            
            for cve in sorted_cves:
                # Format severity with colors
                if cve.severity == "critical":
                    severity_text = "[red bold]CRITICAL[/red bold]"
                elif cve.severity == "high":
                    severity_text = "[red]HIGH[/red]"
                elif cve.severity == "medium":
                    severity_text = "[yellow]MEDIUM[/yellow]"
                elif cve.severity == "low":
                    severity_text = "[green]LOW[/green]"
                else:
                    severity_text = cve.severity.upper()
                
                # Truncate description if too long
                description = cve.description
                if len(description) > 60:
                    description = description[:57] + "..."
                
                table.add_row(
                    cve.cve_id,
                    severity_text,
                    f"{cve.score:.1f}",
                    description
                )
            
            console.print(table)
            console.print()
    
    def export_vulnerabilities_json(self, vulnerabilities: Dict[Tuple[str, int], List[CVEInfo]], 
                                  filename: str):
        """Export vulnerabilities to JSON format."""
        
        export_data = {}
        
        for (host, port), cves in vulnerabilities.items():
            key = f"{host}:{port}"
            export_data[key] = []
            
            for cve in cves:
                export_data[key].append({
                    "cve_id": cve.cve_id,
                    "description": cve.description,
                    "severity": cve.severity,
                    "score": cve.score,
                    "affected_products": cve.affected_products,
                    "affected_versions": cve.affected_versions,
                    "published_date": cve.published_date,
                    "references": cve.references
                })
        
        with open(filename, 'w') as f:
            json.dump(export_data, f, indent=2)
        
        console.print(f"[green]✓[/green] Vulnerabilities exported to {filename}")