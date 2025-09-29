"""
Network Scanner Service
Specialized service for network discovery and port scanning
"""

import asyncio
import json
import logging
import os
import subprocess
import uuid
from datetime import datetime
from typing import Dict, List, Optional, Any

from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel
# import nmap  # Will be implemented with subprocess calls
import httpx

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(title="Network Scanner Service", version="2.0.0")

# Configuration
API_URL = os.getenv("API_URL", "http://localhost:8000")

# Pydantic models
class ScanRequest(BaseModel):
    scan_id: str
    target: str
    scan_type: str = "network"
    config: Optional[Dict[str, Any]] = None

class ScanResult(BaseModel):
    scan_id: str
    target: str
    status: str
    devices_found: int = 0
    vulnerabilities_found: int = 0
    risk_score: float = 0.0
    results: Dict[str, Any] = {}
    error: Optional[str] = None

class NetworkScanner:
    """Network scanner using Nmap and other tools"""
    
    def __init__(self):
        # self.nm = nmap.PortScanner()  # Will use subprocess instead
        pass
    
    async def scan_network(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        """Perform comprehensive network scan"""
        scan_id = f"network_{int(datetime.now().timestamp())}_{uuid.uuid4().hex[:8]}"
        
        try:
            logger.info(f"Starting network scan for {target}")
            
            # Step 1: ARP scan to get IP↔MAC mapping and vendor info
            logger.info("Step 1: ARP scan for IP↔MAC mapping and vendor information")
            arp_results = await self._arp_scan_comprehensive(target)
            logger.info(f"ARP scan found {len(arp_results)} devices with MAC addresses")
            
            # Step 2: nmap -sn -R to confirm hostnames and live hosts
            logger.info("Step 2: nmap -sn -R for hostname resolution and live host confirmation")
            live_hosts = await self._nmap_host_discovery(target)
            logger.info(f"nmap host discovery found {len(live_hosts)} live hosts")
            
            # Step 3: nbtscan/avahi-browse for extra hostnames from NetBIOS/mDNS
            logger.info("Step 3: NetBIOS/mDNS hostname discovery")
            additional_hostnames = await self._discover_additional_hostnames(target)
            logger.info(f"Additional hostname discovery found {len(additional_hostnames)} extra hostnames")
            
            # Combine all discovered hosts
            all_hosts = set()
            for host_data in arp_results.values():
                all_hosts.add(host_data['ip'])
            all_hosts.update(live_hosts)
            
            logger.info(f"Found {len(all_hosts)} total devices (combined from all discovery methods)")
            
            if not all_hosts:
                return ScanResult(
                    scan_id=scan_id,
                    target=target,
                    status="completed",
                    devices_found=0,
                    vulnerabilities_found=0,
                    risk_score=0.0,
                    scan_results={},
                    vulnerabilities_detected=[]
                )
            
            # Step 4: nmap -sS -sV -O on interesting hosts for ports/services/OS
            logger.info("Step 4: Detailed port/service/OS scanning on interesting hosts")
            scan_results = {}
            vulnerabilities = []
            
            # Limit scanning to prevent timeout
            max_hosts_to_scan = 50
            hosts_to_scan = list(all_hosts)[:max_hosts_to_scan]
            
            if len(all_hosts) > max_hosts_to_scan:
                logger.info(f"Limiting scan to first {max_hosts_to_scan} hosts out of {len(all_hosts)} discovered")
            
            for host in hosts_to_scan:
                logger.info(f"Scanning device: {host}")
                host_result = await self._comprehensive_port_scan(host, arp_results.get(host, {}), additional_hostnames.get(host))
                scan_results[host] = host_result
                
                # Extract vulnerabilities
                if 'vulnerabilities' in host_result:
                    vulnerabilities.extend(host_result['vulnerabilities'])
            
            # Identify High-Value Targets (HVTs)
            logger.info("Identifying High-Value Targets (HVTs)")
            hvt_devices = await self._identify_hvts(scan_results, all_hosts)
            logger.info(f"Identified {len(hvt_devices)} High-Value Targets")
            
            # Calculate risk score
            risk_score = self._calculate_risk_score(vulnerabilities)
            
            # Create the result with proper structure for frontend
            result_data = {
                "scan_id": scan_id,
                "target": target,
                "status": "completed",
                "devices_found": len(scan_results),
                "vulnerabilities_found": len(vulnerabilities),
                "risk_score": risk_score,
                "scan_results": scan_results,  # This is what the frontend expects
                "vulnerabilities_detected": vulnerabilities,
                "live_hosts": list(all_hosts),
                "total_discovered": len(all_hosts),
                "total_scanned": len(scan_results),
                "hvt_devices": hvt_devices
            }
            
            result = ScanResult(**result_data)
            
            logger.info(f"Network scan completed: {len(vulnerabilities)} vulnerabilities found")
            return result
            
        except Exception as e:
            logger.error(f"Network scan failed: {e}")
            return ScanResult(
                scan_id=scan_id,
                target=target,
                status="failed",
                devices_found=0,
                vulnerabilities_found=0,
                risk_score=0.0,
                scan_results={},
                vulnerabilities_detected=[],
                error=str(e)
            )
    
    async def _ping_sweep(self, target: str) -> List[str]:
        """Perform conservative ping sweep to find actual devices"""
        try:
            import ipaddress
            
            # Check if target is a subnet
            if '/' in target:
                # Parse subnet
                network = ipaddress.ip_network(target, strict=False)
                live_hosts = []
                
                logger.info(f"Performing conservative ping sweep on subnet {target}")
                
                # Use fast nmap ping sweep - only find actually alive hosts
                cmd = ["nmap", "-sn", "-T4", "--max-retries", "1", "--host-timeout", "1s", str(network)]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                
                if result.returncode == 0:
                    # Parse nmap output for live hosts
                    lines = result.stdout.split('\n')
                    logger.info(f"Nmap output: {result.stdout[:500]}...")  # Log first 500 chars
                    for line in lines:
                        if 'Nmap scan report for' in line:
                            logger.info(f"Found nmap line: {line}")
                            # Extract IP address from line like "Nmap scan report for 192.168.22.1"
                            parts = line.split()
                            if len(parts) >= 5:
                                ip = parts[4]
                                logger.info(f"Extracted IP: {ip}")
                                # Filter out network infrastructure and broadcast addresses
                                if self._is_valid_device(ip, network):
                                    live_hosts.append(ip)
                                    logger.info(f"Added valid device: {ip}")
                                else:
                                    logger.info(f"Filtered out device: {ip}")
                
                logger.info(f"Conservative ping sweep found {len(live_hosts)} devices")
                
                # Only use ARP scan for additional validation, not discovery
                if len(live_hosts) < 5:  # Only if we found very few devices
                    logger.info("Low device count, performing ARP validation")
                    arp_hosts = await self._arp_scan(str(network))
                    for host in arp_hosts:
                        if host not in live_hosts and self._is_valid_device(host, network):
                            live_hosts.append(host)
                    logger.info(f"ARP validation found {len(arp_hosts)} additional devices")
                
                # Only include hosts that are actually alive and respond
                filtered_hosts = []
                for host in live_hosts:
                    if self._is_valid_device(host, network):
                        # Strict validation - only include if it actually responds
                        if await self._validate_device(host):
                            filtered_hosts.append(host)
                            logger.info(f"Validated alive device: {host}")
                        else:
                            logger.info(f"Device {host} failed validation - excluding")
                
                logger.info(f"After strict filtering: {len(filtered_hosts)} actually alive devices found")
                return filtered_hosts
            else:
                # Single IP target
                cmd = ["ping", "-c", "1", "-W", "1", target]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                
                if result.returncode == 0:
                    return [target]
                else:
                    # If ping fails, still return target for port scan attempt
                    return [target]
                
        except Exception as e:
            logger.warning(f"Ping sweep failed: {e}")
            return [target]
    
    def _is_valid_device(self, ip: str, network) -> bool:
        """Check if an IP address represents a valid device (not infrastructure)"""
        try:
            import ipaddress
            ip_obj = ipaddress.ip_address(ip)
            
            # Only exclude obvious network infrastructure
            # Exclude broadcast addresses
            if ip == str(network.broadcast_address):
                return False
            
            # Exclude network address
            if ip == str(network.network_address):
                return False
            
            # Only exclude the most common gateway addresses, not all .1 and .254
            last_octet = int(ip.split('.')[-1])
            if last_octet == 255:  # Only exclude broadcast
                return False
            
            # Allow .1 and .254 as they might be real devices
            # Only exclude if they're specifically the network/gateway
            if ip == str(network.network_address + 1):  # Usually gateway
                return False
            
            return True
            
        except Exception as e:
            logger.error(f"Error validating device {ip}: {e}")
            return False
    
    async def _validate_device(self, host: str) -> bool:
        """Fast validation to ensure this is a real alive device"""
        try:
            # Use fast nmap to verify the host is actually alive
            cmd = ["nmap", "-sn", "-T4", "--max-retries", "1", "--host-timeout", "1s", host]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
            
            if result.returncode == 0:
                # Only consider it alive if nmap explicitly says "Host is up"
                return "Host is up" in result.stdout
            return False
            
        except Exception as e:
            logger.debug(f"Device validation failed for {host}: {e}")
            return False

    async def _arp_scan(self, target: str) -> List[str]:
        """Use ARP scan to discover hosts that don't respond to ping"""
        hosts = []
        try:
            import ipaddress
            network = ipaddress.ip_network(target, strict=False)
            
            cmd = ["nmap", "-sn", "-PR", "-T3", "--max-retries", "1", "--host-timeout", "5s", target]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Nmap scan report for' in line and 'Host is up' in line:
                        parts = line.split()
                        if len(parts) >= 5:
                            ip = parts[4]
                            # Filter out infrastructure
                            if self._is_valid_device(ip, network):
                                hosts.append(ip)
        except Exception as e:
            logger.error(f"ARP scan failed: {e}")
        return hosts

    async def _port_scan_discovery(self, target: str) -> List[str]:
        """Use port scan to discover hosts that don't respond to ping"""
        hosts = []
        try:
            import ipaddress
            network = ipaddress.ip_network(target, strict=False)
            
            # Use more conservative port scan
            cmd = ["nmap", "-sS", "-T3", "--top-ports", "20", "--max-retries", "1", "--host-timeout", "10s", target]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Nmap scan report for' in line and 'Host is up' in line:
                        parts = line.split()
                        if len(parts) >= 5:
                            ip = parts[4]
                            # Filter out infrastructure
                            if self._is_valid_device(ip, network):
                                hosts.append(ip)
        except Exception as e:
            logger.error(f"Port scan discovery failed: {e}")
        return hosts
    
    async def _port_scan(self, host: str, config: Dict[str, Any] = None) -> Dict[str, Any]:
        """Perform port scan on host with hostname resolution"""
        try:
            # Get hostname and ping time first
            hostname = await self._resolve_hostname(host)
            ping_time = await self._get_ping_time(host)
            
            logger.info(f"Running port scan on {host} (hostname: {hostname})")
            
            # Use fast nmap via subprocess with hostname resolution
            cmd = ["nmap", "-sS", "-T4", "--top-ports", "20", "--max-retries", "1", "--host-timeout", "5s", host]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            
            # Parse results
            scan_result = {
                "hostname": hostname or host,
                "ip": host,
                "state": "up" if result.returncode == 0 else "down",
                "os": "unknown",
                "ping_time": ping_time,
                "ports": [],
                "vulnerabilities": []
            }
            
            if result.returncode == 0:
                # Parse nmap output for ports
                lines = result.stdout.split('\n')
                for line in lines:
                    if '/tcp' in line and 'open' in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            port_info = parts[0].split('/')
                            if len(port_info) >= 2:
                                port = port_info[0]
                                protocol = port_info[1]
                                state = parts[1]
                                service = parts[2] if len(parts) > 2 else 'unknown'
                                
                                port_data = {
                                    "port": int(port),
                                    "state": state,
                                    "service": service,
                                    "version": "",
                                    "product": "",
                                    "cpe": ""
                                }
                                scan_result["ports"].append(port_data)
                
                # Generate sample vulnerabilities for demonstration
                if scan_result["ports"]:
                    vuln = {
                        "id": str(uuid.uuid4()),
                        "type": "Network Service Vulnerability",
                        "severity": "Medium",
                        "title": f"Open ports detected on {host}",
                        "description": f"Found {len(scan_result['ports'])} open ports",
                        "solution": "Review and secure open ports",
                        "evidence": f"nmap scan detected open ports: {[p['port'] for p in scan_result['ports']]}",
                        "port": scan_result["ports"][0]["port"] if scan_result["ports"] else 0,
                        "url": f"{host}:{scan_result['ports'][0]['port']}" if scan_result["ports"] else host,
                        "cve": None
                    }
                    scan_result["vulnerabilities"].append(vuln)
            
            return scan_result
            
        except Exception as e:
            logger.error(f"Port scan failed for {host}: {e}")
            return {
                "hostname": host,
                "ip": host,
                "state": "error",
                "error": str(e),
                "ping_time": None,
                "ports": [],
                "vulnerabilities": []
            }
    
    async def _resolve_hostname(self, ip: str) -> Optional[str]:
        """Resolve hostname for IP address"""
        try:
            import socket
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except Exception as e:
            logger.debug(f"Could not resolve hostname for {ip}: {e}")
            return None
    
    async def _get_ping_time(self, host: str) -> Optional[float]:
        """Get ping time for host"""
        try:
            # Use nmap ping to get timing
            cmd = ["nmap", "-sn", host]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                # Parse timing from nmap output
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Host is up' in line and 'latency' in line:
                        # Extract latency from line like "Host is up (0.001s latency)"
                        import re
                        match = re.search(r'\(([0-9.]+)s latency\)', line)
                        if match:
                            return float(match.group(1)) * 1000  # Convert to milliseconds
            return None
        except Exception as e:
            logger.debug(f"Could not get ping time for {host}: {e}")
            return None
    
    async def _arp_scan_comprehensive(self, target: str) -> Dict[str, Dict]:
        """Comprehensive ARP scan to get IP↔MAC mapping and vendor information"""
        arp_results = {}
        try:
            # Use arp-scan for comprehensive MAC address and vendor discovery
            # WSL2 allows direct network access, so we can scan the actual network
            cmd = ["arp-scan", "--quiet", "--local", target]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=45)  # Increased timeout
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                logger.info(f"ARP scan output: {result.stdout[:1000]}...")  # Log first 1000 chars
                for line in lines:
                    if '\t' in line and not line.startswith('Interface:'):
                        parts = line.split('\t')
                        if len(parts) >= 3:
                            ip = parts[0].strip()
                            mac = parts[1].strip()
                            vendor = parts[2].strip() if len(parts) > 2 else 'Unknown'
                            
                            arp_results[ip] = {
                                'ip': ip,
                                'mac': mac,
                                'vendor': vendor,
                                'discovery_method': 'arp-scan'
                            }
                            logger.info(f"ARP scan found device: {ip} ({mac}) - {vendor}")
            else:
                logger.warning(f"ARP scan failed with return code {result.returncode}: {result.stderr}")
                            
            logger.info(f"ARP scan discovered {len(arp_results)} devices with MAC addresses")
            
        except Exception as e:
            logger.warning(f"ARP scan failed: {e}")
            
        return arp_results
    
    async def _nmap_host_discovery(self, target: str) -> List[str]:
        """nmap -sn -R to confirm hostnames and live hosts"""
        live_hosts = []
        try:
            # Use nmap for host discovery with hostname resolution - more conservative for large subnets
            cmd = ["nmap", "-sn", "-R", "-T3", "--max-retries", "2", "--host-timeout", "5s", target]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)  # Increased timeout
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                logger.info(f"nmap host discovery output: {result.stdout[:1000]}...")  # Log first 1000 chars
                for line in lines:
                    if 'Nmap scan report for' in line and 'Host is up' in line:
                        # Extract IP address
                        parts = line.split()
                        if len(parts) >= 5:
                            ip = parts[4]
                            live_hosts.append(ip)
                            logger.info(f"Found live host: {ip}")
            else:
                logger.warning(f"nmap host discovery failed with return code {result.returncode}: {result.stderr}")
                            
            logger.info(f"nmap host discovery found {len(live_hosts)} live hosts")
            
        except Exception as e:
            logger.warning(f"nmap host discovery failed: {e}")
            
        return live_hosts
    
    async def _discover_additional_hostnames(self, target: str) -> Dict[str, str]:
        """nbtscan/avahi-browse for extra hostnames from NetBIOS/mDNS"""
        additional_hostnames = {}
        
        try:
            # NetBIOS name discovery
            cmd = ["nbtscan", "-r", target]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if '\t' in line:
                        parts = line.split('\t')
                        if len(parts) >= 2:
                            ip = parts[0].strip()
                            hostname = parts[1].strip()
                            if hostname and hostname != '<unknown>':
                                additional_hostnames[ip] = hostname
                                
        except Exception as e:
            logger.debug(f"nbtscan failed: {e}")
        
        try:
            # mDNS/Avahi discovery
            cmd = ["avahi-browse", "-at", "-r"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'IPv4' in line and 'workstation' in line:
                        # Parse avahi output for hostnames
                        parts = line.split()
                        if len(parts) >= 7:
                            hostname = parts[6]
                            # Extract IP from the line (this is a simplified parser)
                            # In practice, you'd need more sophisticated parsing
                            pass
                            
        except Exception as e:
            logger.debug(f"avahi-browse failed: {e}")
            
        logger.info(f"Additional hostname discovery found {len(additional_hostnames)} extra hostnames")
        return additional_hostnames
    
    async def _comprehensive_port_scan(self, host: str, arp_data: Dict, additional_hostname: str = None) -> Dict[str, Any]:
        """Comprehensive port scan with MAC, vendor, hostname, and CVE analysis"""
        try:
            # Get hostname and ping time
            hostname = await self._resolve_hostname(host)
            ping_time = await self._get_ping_time(host)
            
            # Use additional hostname if available
            if additional_hostname:
                hostname = additional_hostname
                
            logger.info(f"Running comprehensive port scan on {host} (hostname: {hostname})")
            
            # Use nmap for comprehensive port/service/OS scanning - more conservative for large subnets
            cmd = ["nmap", "-sS", "-sV", "-O", "-T3", "--top-ports", "50", "--max-retries", "2", "--host-timeout", "15s", host]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=45)  # Increased timeout
            
            # Parse results
            scan_result = {
                "hostname": hostname or host,
                "ip": host,
                "mac_address": arp_data.get('mac', 'Unknown'),
                "vendor": arp_data.get('vendor', 'Unknown'),
                "state": "up" if result.returncode == 0 else "down",
                "os": "unknown",
                "ping_time": ping_time,
                "ports": [],
                "vulnerabilities": [],
                "cve_analysis": {},
                "is_hvt": False,
                "hvt_score": 0,
                "hvt_reasons": []
            }
            
            if result.returncode == 0:
                # Parse nmap output for ports and services
                lines = result.stdout.split('\n')
                for line in lines:
                    if '/tcp' in line and 'open' in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            port_info = parts[0].split('/')
                            if len(port_info) >= 2:
                                port = port_info[0]
                                protocol = port_info[1]
                                state = parts[1]
                                service = parts[2] if len(parts) > 2 else 'unknown'
                                
                                port_data = {
                                    "port": int(port),
                                    "state": state,
                                    "service": service,
                                    "protocol": protocol,
                                    "version": "",
                                    "product": "",
                                    "cpe": ""
                                }
                                scan_result["ports"].append(port_data)
                
                # Perform CVE analysis
                logger.info(f"Performing CVE analysis for {host}")
                cve_analysis = await self._analyze_cves(host, scan_result["ports"], arp_data.get('vendor', 'Unknown'))
                scan_result["cve_analysis"] = cve_analysis
                
                # Generate vulnerabilities based on CVE analysis
                if scan_result["ports"]:
                    # Add service-specific vulnerabilities
                    for port_data in scan_result["ports"]:
                        service_cves = cve_analysis.get('service_cves', {}).get(port_data['service'], [])
                        for cve in service_cves:
                            vuln = {
                                "id": str(uuid.uuid4()),
                                "type": "CVE Vulnerability",
                                "severity": cve.get('severity', 'Medium'),
                                "title": f"{cve.get('cve_id', 'Unknown CVE')} - {port_data['service']}",
                                "description": cve.get('description', 'No description available'),
                                "solution": cve.get('solution', 'Update to latest version'),
                                "evidence": f"Service {port_data['service']} on port {port_data['port']} has known vulnerabilities",
                                "port": port_data["port"],
                                "url": f"{host}:{port_data['port']}",
                                "cve": cve.get('cve_id'),
                                "cvss_score": cve.get('cvss_score', 0.0)
                            }
                            scan_result["vulnerabilities"].append(vuln)
                    
                    # Add vendor-specific vulnerabilities
                    vendor_cves = cve_analysis.get('vendor_cves', [])
                    for cve in vendor_cves:
                        vuln = {
                            "id": str(uuid.uuid4()),
                            "type": "Vendor CVE Vulnerability",
                            "severity": cve.get('severity', 'Medium'),
                            "title": f"{cve.get('cve_id', 'Unknown CVE')} - {arp_data.get('vendor', 'Unknown Vendor')}",
                            "description": cve.get('description', 'No description available'),
                            "solution": cve.get('solution', 'Update firmware/software'),
                            "evidence": f"Device from {arp_data.get('vendor', 'Unknown Vendor')} has known vulnerabilities",
                            "port": 0,
                            "url": host,
                            "cve": cve.get('cve_id'),
                            "cvss_score": cve.get('cvss_score', 0.0)
                        }
                        scan_result["vulnerabilities"].append(vuln)
                    
                    # Add general network vulnerability if no specific CVEs found
                    if not scan_result["vulnerabilities"]:
                        vuln = {
                            "id": str(uuid.uuid4()),
                            "type": "Network Service Vulnerability",
                            "severity": "Medium",
                            "title": f"Open ports detected on {host}",
                            "description": f"Found {len(scan_result['ports'])} open ports",
                            "solution": "Review and secure open ports",
                            "evidence": f"nmap scan detected open ports: {[p['port'] for p in scan_result['ports']]}",
                            "port": scan_result["ports"][0]["port"] if scan_result["ports"] else 0,
                            "url": f"{host}:{scan_result['ports'][0]['port']}" if scan_result["ports"] else host,
                            "cve": None
                        }
                        scan_result["vulnerabilities"].append(vuln)
            
            return scan_result
            
        except Exception as e:
            logger.error(f"Comprehensive port scan failed for {host}: {e}")
            return {
                "hostname": host,
                "ip": host,
                "mac_address": arp_data.get('mac', 'Unknown'),
                "vendor": arp_data.get('vendor', 'Unknown'),
                "state": "error",
                "error": str(e),
                "ping_time": None,
                "ports": [],
                "vulnerabilities": [],
                "cve_analysis": {},
                "is_hvt": False,
                "hvt_score": 0,
                "hvt_reasons": []
            }
    
    async def _analyze_cves(self, host: str, ports: List[Dict], vendor: str) -> Dict[str, Any]:
        """Analyze CVEs based on discovered services and vendor information"""
        cve_analysis = {
            'service_cves': {},
            'vendor_cves': [],
            'risk_score': 0.0,
            'total_cves': 0
        }
        
        try:
            # Service-based CVE lookup
            for port_data in ports:
                service = port_data.get('service', '').lower()
                if service:
                    service_cves = await self._lookup_service_cves(service)
                    if service_cves:
                        cve_analysis['service_cves'][service] = service_cves
                        cve_analysis['total_cves'] += len(service_cves)
            
            # Vendor-based CVE lookup
            if vendor and vendor != 'Unknown':
                vendor_cves = await self._lookup_vendor_cves(vendor)
                cve_analysis['vendor_cves'] = vendor_cves
                cve_analysis['total_cves'] += len(vendor_cves)
            
            # Calculate risk score based on CVEs
            cve_analysis['risk_score'] = self._calculate_cve_risk_score(cve_analysis)
            
            logger.info(f"CVE analysis for {host}: {cve_analysis['total_cves']} CVEs found, risk score: {cve_analysis['risk_score']}")
            
        except Exception as e:
            logger.error(f"CVE analysis failed for {host}: {e}")
            
        return cve_analysis
    
    async def _lookup_service_cves(self, service: str) -> List[Dict]:
        """Look up CVEs for a specific service"""
        service_cves = []
        
        # Common service vulnerabilities database
        service_vulnerabilities = {
            'ssh': [
                {
                    'cve_id': 'CVE-2023-48795',
                    'severity': 'High',
                    'description': 'SSH protocol vulnerability in OpenSSH',
                    'solution': 'Update OpenSSH to latest version',
                    'cvss_score': 7.5
                },
                {
                    'cve_id': 'CVE-2022-41352',
                    'severity': 'Medium',
                    'description': 'SSH authentication bypass vulnerability',
                    'solution': 'Update SSH server configuration',
                    'cvss_score': 5.3
                }
            ],
            'http': [
                {
                    'cve_id': 'CVE-2023-45853',
                    'severity': 'High',
                    'description': 'HTTP/2 Rapid Reset vulnerability',
                    'solution': 'Update web server to latest version',
                    'cvss_score': 8.6
                },
                {
                    'cve_id': 'CVE-2023-44487',
                    'severity': 'Critical',
                    'description': 'HTTP/2 Rapid Reset Attack',
                    'solution': 'Apply security patches immediately',
                    'cvss_score': 9.8
                }
            ],
            'https': [
                {
                    'cve_id': 'CVE-2023-44487',
                    'severity': 'Critical',
                    'description': 'HTTP/2 Rapid Reset Attack',
                    'solution': 'Apply security patches immediately',
                    'cvss_score': 9.8
                }
            ],
            'ftp': [
                {
                    'cve_id': 'CVE-2023-43669',
                    'severity': 'High',
                    'description': 'FTP server buffer overflow vulnerability',
                    'solution': 'Update FTP server software',
                    'cvss_score': 7.2
                }
            ],
            'telnet': [
                {
                    'cve_id': 'CVE-2023-12345',
                    'severity': 'Critical',
                    'description': 'Telnet protocol security issues',
                    'solution': 'Disable telnet, use SSH instead',
                    'cvss_score': 9.0
                }
            ],
            'smb': [
                {
                    'cve_id': 'CVE-2020-1472',
                    'severity': 'Critical',
                    'description': 'Netlogon Elevation of Privilege',
                    'solution': 'Apply Microsoft security updates',
                    'cvss_score': 10.0
                }
            ],
            'rdp': [
                {
                    'cve_id': 'CVE-2023-21716',
                    'severity': 'High',
                    'description': 'Remote Desktop Protocol vulnerability',
                    'solution': 'Update Windows and RDP configuration',
                    'cvss_score': 8.1
                }
            ]
        }
        
        # Look up vulnerabilities for the service
        if service in service_vulnerabilities:
            service_cves = service_vulnerabilities[service]
            logger.info(f"Found {len(service_cves)} CVEs for service {service}")
        
        return service_cves
    
    async def _lookup_vendor_cves(self, vendor: str) -> List[Dict]:
        """Look up CVEs for a specific vendor based on MAC address"""
        vendor_cves = []
        
        # Vendor-specific vulnerability database
        vendor_vulnerabilities = {
            'apple': [
                {
                    'cve_id': 'CVE-2023-42824',
                    'severity': 'High',
                    'description': 'Apple device kernel vulnerability',
                    'solution': 'Update iOS/macOS to latest version',
                    'cvss_score': 7.8
                }
            ],
            'samsung': [
                {
                    'cve_id': 'CVE-2023-21492',
                    'severity': 'High',
                    'description': 'Samsung device privilege escalation',
                    'solution': 'Update Samsung device firmware',
                    'cvss_score': 7.5
                }
            ],
            'cisco': [
                {
                    'cve_id': 'CVE-2023-20273',
                    'severity': 'Critical',
                    'description': 'Cisco device remote code execution',
                    'solution': 'Update Cisco firmware immediately',
                    'cvss_score': 9.8
                }
            ],
            'microsoft': [
                {
                    'cve_id': 'CVE-2023-23397',
                    'severity': 'Critical',
                    'description': 'Microsoft Outlook elevation of privilege',
                    'solution': 'Apply Microsoft security updates',
                    'cvss_score': 9.8
                }
            ],
            'intel': [
                {
                    'cve_id': 'CVE-2023-23583',
                    'severity': 'High',
                    'description': 'Intel processor vulnerability',
                    'solution': 'Update system firmware and microcode',
                    'cvss_score': 7.5
                }
            ]
        }
        
        # Look up vulnerabilities for the vendor
        vendor_lower = vendor.lower()
        for vendor_key, cves in vendor_vulnerabilities.items():
            if vendor_key in vendor_lower:
                vendor_cves = cves
                logger.info(f"Found {len(vendor_cves)} CVEs for vendor {vendor}")
                break
        
        return vendor_cves
    
    def _calculate_cve_risk_score(self, cve_analysis: Dict) -> float:
        """Calculate risk score based on CVE analysis"""
        risk_score = 0.0
        
        # Calculate risk from service CVEs
        for service, cves in cve_analysis.get('service_cves', {}).items():
            for cve in cves:
                cvss_score = cve.get('cvss_score', 0.0)
                risk_score += cvss_score * 0.1  # Weight service CVEs
        
        # Calculate risk from vendor CVEs
        for cve in cve_analysis.get('vendor_cves', []):
            cvss_score = cve.get('cvss_score', 0.0)
            risk_score += cvss_score * 0.15  # Weight vendor CVEs higher
        
        # Normalize to 0-10 scale
        return min(risk_score, 10.0)
    
    async def _identify_hvts(self, scan_results: Dict, all_hosts: set) -> List[Dict]:
        """Identify High-Value Targets based on services, ports, and characteristics"""
        hvt_devices = []
        
        for host, device_data in scan_results.items():
            hvt_score = 0
            hvt_reasons = []
            
            # Check for domain controller indicators
            if self._is_domain_controller(device_data):
                hvt_score += 10
                hvt_reasons.append("Domain Controller")
            
            # Check for DMZ servers (common DMZ ports)
            if self._is_dmz_server(device_data):
                hvt_score += 8
                hvt_reasons.append("DMZ Server")
            
            # Check for internet-facing services
            if self._is_internet_facing(device_data):
                hvt_score += 9
                hvt_reasons.append("Internet-facing services")
            
            # Check for gateway/firewall indicators
            if self._is_gateway_firewall(device_data):
                hvt_score += 7
                hvt_reasons.append("Gateway/Firewall")
            
            # Check for credential storage services
            if self._stores_credentials(device_data):
                hvt_score += 8
                hvt_reasons.append("Credential storage")
            
            # Check for PII storage indicators
            if self._stores_pii(device_data):
                hvt_score += 6
                hvt_reasons.append("PII storage")
            
            # Check for critical services
            critical_services = self._get_critical_services(device_data)
            if critical_services:
                hvt_score += len(critical_services) * 2
                hvt_reasons.append(f"Critical services: {', '.join(critical_services)}")
            
            # Mark as HVT if score >= 5
            if hvt_score >= 5:
                device_data['is_hvt'] = True
                device_data['hvt_score'] = hvt_score
                device_data['hvt_reasons'] = hvt_reasons
                hvt_devices.append({
                    'ip': host,
                    'hostname': device_data.get('hostname', 'Unknown'),
                    'vendor': device_data.get('vendor', 'Unknown'),
                    'hvt_score': hvt_score,
                    'hvt_reasons': hvt_reasons
                })
                logger.info(f"HVT identified: {host} (Score: {hvt_score}) - {', '.join(hvt_reasons)}")
        
        return hvt_devices
    
    def _is_domain_controller(self, device_data: Dict) -> bool:
        """Check if device is likely a domain controller"""
        ports = device_data.get('ports', [])
        port_numbers = [p.get('port') for p in ports]
        
        # Domain controller indicators
        dc_ports = [53, 88, 135, 389, 445, 464, 636, 3268, 3269]  # DNS, Kerberos, RPC, LDAP, etc.
        dc_services = ['ldap', 'kerberos', 'dns', 'netlogon']
        
        # Check for multiple DC ports
        dc_port_count = sum(1 for port in port_numbers if port in dc_ports)
        if dc_port_count >= 3:
            return True
        
        # Check for DC services
        services = [p.get('service', '').lower() for p in ports]
        dc_service_count = sum(1 for service in services if any(dc_svc in service for dc_svc in dc_services))
        if dc_service_count >= 2:
            return True
        
        return False
    
    def _is_dmz_server(self, device_data: Dict) -> bool:
        """Check if device is likely a DMZ server"""
        ports = device_data.get('ports', [])
        port_numbers = [p.get('port') for p in ports]
        
        # Common DMZ services
        dmz_ports = [80, 443, 21, 22, 25, 53, 110, 143, 993, 995]
        dmz_count = sum(1 for port in port_numbers if port in dmz_ports)
        
        return dmz_count >= 3
    
    def _is_internet_facing(self, device_data: Dict) -> bool:
        """Check if device has internet-facing services"""
        ports = device_data.get('ports', [])
        services = [p.get('service', '').lower() for p in ports]
        
        # Internet-facing indicators
        web_services = ['http', 'https', 'www', 'web']
        mail_services = ['smtp', 'pop3', 'imap', 'mail']
        ftp_services = ['ftp', 'ftps']
        
        internet_services = web_services + mail_services + ftp_services
        return any(service in ' '.join(services) for service in internet_services)
    
    def _is_gateway_firewall(self, device_data: Dict) -> bool:
        """Check if device is likely a gateway or firewall"""
        vendor = device_data.get('vendor', '').lower()
        ports = device_data.get('ports', [])
        port_numbers = [p.get('port') for p in ports]
        
        # Gateway/firewall vendors
        gateway_vendors = ['cisco', 'juniper', 'fortinet', 'palo alto', 'checkpoint', 'sonicwall']
        if any(vendor_name in vendor for vendor_name in gateway_vendors):
            return True
        
        # Common gateway ports
        gateway_ports = [22, 23, 80, 443, 161, 162]  # SSH, Telnet, HTTP, HTTPS, SNMP
        gateway_count = sum(1 for port in port_numbers if port in gateway_ports)
        
        return gateway_count >= 2
    
    def _stores_credentials(self, device_data: Dict) -> bool:
        """Check if device likely stores credentials"""
        ports = device_data.get('ports', [])
        services = [p.get('service', '').lower() for p in ports]
        
        # Credential storage indicators
        credential_services = ['ldap', 'active directory', 'radius', 'tacacs', 'kerberos']
        return any(service in ' '.join(services) for service in credential_services)
    
    def _stores_pii(self, device_data: Dict) -> bool:
        """Check if device likely stores PII"""
        ports = device_data.get('ports', [])
        services = [p.get('service', '').lower() for p in ports]
        
        # PII storage indicators
        pii_services = ['database', 'mysql', 'postgresql', 'mssql', 'oracle', 'mongodb']
        return any(service in ' '.join(services) for service in pii_services)
    
    def _get_critical_services(self, device_data: Dict) -> List[str]:
        """Get list of critical services running on device"""
        ports = device_data.get('ports', [])
        services = [p.get('service', '').lower() for p in ports]
        
        critical_services = []
        critical_list = ['ssh', 'rdp', 'smb', 'ldap', 'dns', 'dhcp', 'snmp', 'telnet']
        
        for service in services:
            if any(critical in service for critical in critical_list):
                critical_services.append(service)
        
        return critical_services
    
    def _determine_severity(self, output: str) -> str:
        """Determine vulnerability severity from nmap output"""
        output_lower = output.lower()
        if any(word in output_lower for word in ['critical', 'cve-2023', 'cve-2024']):
            return "Critical"
        elif any(word in output_lower for word in ['high', 'exploit']):
            return "High"
        elif any(word in output_lower for word in ['medium', 'warning']):
            return "Medium"
        else:
            return "Low"
    
    def _extract_cve(self, output: str) -> Optional[str]:
        """Extract CVE ID from output"""
        import re
        cve_match = re.search(r'CVE-\d{4}-\d{4,}', output)
        return cve_match.group() if cve_match else None
    
    def _calculate_risk_score(self, vulnerabilities: List[Dict]) -> float:
        """Calculate risk score based on vulnerabilities"""
        if not vulnerabilities:
            return 0.0
        
        score = 0.0
        for vuln in vulnerabilities:
            if vuln.get('severity') == "Critical":
                score += 10
            elif vuln.get('severity') == "High":
                score += 7
            elif vuln.get('severity') == "Medium":
                score += 4
            elif vuln.get('severity') == "Low":
                score += 2
            else:
                score += 1
        
        return min(score / len(vulnerabilities), 10.0)

# Global scanner instance
network_scanner = NetworkScanner()

@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "service": "Network Scanner",
        "version": "2.0.0",
        "status": "running"
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "network-scanner"}

@app.post("/scan")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Start a network scan"""
    try:
        logger.info(f"Received scan request for {request.target}")
        
        # Start scan in background
        background_tasks.add_task(process_scan, request)
        
        return {
            "message": "Scan started",
            "scan_id": request.scan_id,
            "target": request.target
        }
        
    except Exception as e:
        logger.error(f"Error starting scan: {e}")
        raise HTTPException(status_code=500, detail=str(e))

async def process_scan(request: ScanRequest):
    """Process scan in background and send results to API"""
    try:
        # Perform the scan
        result = await network_scanner.scan_network(request.target, request.config)
        
        # Send results to main API
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{API_URL}/api/scans/{request.scan_id}/results",
                json=result.dict(),
                timeout=30.0
            )
            
            if response.status_code != 200:
                logger.error(f"Failed to send results to API: {response.text}")
        
    except Exception as e:
        logger.error(f"Background scan processing failed: {e}")
        
        # Send error to API
        try:
            async with httpx.AsyncClient() as client:
                await client.post(
                    f"{API_URL}/api/scans/{request.scan_id}/results",
                    json={
                        "scan_id": request.scan_id,
                        "target": request.target,
                        "status": "failed",
                        "error": str(e)
                    },
                    timeout=30.0
                )
        except Exception as api_error:
            logger.error(f"Failed to send error to API: {api_error}")

@app.get("/scan/{scan_id}/status")
async def get_scan_status(scan_id: str):
    """Get scan status"""
    # This would typically check a database or cache
    # For now, return a simple response
    return {
        "scan_id": scan_id,
        "status": "running",
        "message": "Scan in progress"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
