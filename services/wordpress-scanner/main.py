"""
WordPress Scanner Service
Specialized service for WordPress security scanning
"""

import asyncio
import json
import logging
import os
import subprocess
import uuid
from datetime import datetime
from typing import Dict, List, Optional, Any
from urllib.parse import urlparse, urljoin

from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel
import httpx
import requests
from bs4 import BeautifulSoup

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(title="WordPress Scanner Service", version="2.0.0")

# Configuration
API_URL = os.getenv("API_URL", "http://localhost:8000")

# Pydantic models
class ScanRequest(BaseModel):
    scan_id: str
    target: str
    scan_type: str = "wordpress"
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

class WordPressScanner:
    """WordPress-specific security scanner"""
    
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
    
    async def scan_wordpress(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        """Perform comprehensive WordPress security scan"""
        scan_id = f"wp_{int(datetime.now().timestamp())}_{uuid.uuid4().hex[:8]}"
        
        try:
            logger.info(f"Starting WordPress scan for {target}")
            
            # Normalize URL
            if not target.startswith(('http://', 'https://')):
                target = 'https://' + target
            
            # Check if it's actually WordPress
            if not await self._is_wordpress_site(target):
                return ScanResult(
                    scan_id=scan_id,
                    target=target,
                    status="failed",
                    error="Target does not appear to be a WordPress site"
                )
            
            # Perform WordPress-specific security tests
            vulnerabilities = []
            vulnerabilities.extend(await self._wpscan_analysis(target))
            vulnerabilities.extend(await self._check_wordpress_version(target))
            vulnerabilities.extend(await self._check_plugins(target))
            vulnerabilities.extend(await self._check_themes(target))
            vulnerabilities.extend(await self._check_wordpress_files(target))
            vulnerabilities.extend(await self._check_user_enumeration(target))
            vulnerabilities.extend(await self._check_xmlrpc(target))
            vulnerabilities.extend(await self._check_wp_config(target))
            
            # Calculate risk score
            risk_score = self._calculate_risk_score(vulnerabilities)
            
            result = ScanResult(
                scan_id=scan_id,
                target=target,
                status="completed",
                devices_found=1,  # WordPress scan typically targets one site
                vulnerabilities_found=len(vulnerabilities),
                risk_score=risk_score,
                results={
                    "target": target,
                    "vulnerabilities": vulnerabilities,
                    "scan_timestamp": datetime.now().isoformat()
                }
            )
            
            logger.info(f"WordPress scan completed: {len(vulnerabilities)} vulnerabilities found")
            return result
            
        except Exception as e:
            logger.error(f"WordPress scan failed: {e}")
            return ScanResult(
                scan_id=scan_id,
                target=target,
                status="failed",
                error=str(e)
            )
    
    async def _is_wordpress_site(self, url: str) -> bool:
        """Check if the target is a WordPress site"""
        try:
            response = self.session.get(url, timeout=10)
            
            # Check for WordPress indicators
            wordpress_indicators = [
                'wp-content',
                'wp-includes',
                'wp-admin',
                'wordpress',
                'wp-json'
            ]
            
            content_lower = response.text.lower()
            return any(indicator in content_lower for indicator in wordpress_indicators)
            
        except Exception as e:
            logger.warning(f"WordPress detection failed: {e}")
            return False
    
    async def _wpscan_analysis(self, url: str) -> List[Dict]:
        """Use WPScan for comprehensive WordPress analysis"""
        vulnerabilities = []
        
        try:
            # Run WPScan
            cmd = ["wpscan", "--url", url, "--format", "json", "--no-banner", "--disable-tls-checks"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.returncode == 0 and result.stdout:
                try:
                    wpscan_data = json.loads(result.stdout)
                    
                    # Parse vulnerabilities
                    if 'vulnerabilities' in wpscan_data:
                        for vuln in wpscan_data['vulnerabilities']:
                            vulnerability = {
                                "id": str(uuid.uuid4()),
                                "type": "WordPress Vulnerability",
                                "severity": self._map_wpscan_severity(vuln.get('severity', 'unknown')),
                                "title": vuln.get('title', 'WordPress vulnerability'),
                                "description": vuln.get('description', ''),
                                "solution": "Update WordPress core, plugins, or themes",
                                "evidence": f"WPScan detected: {vuln.get('title', '')}",
                                "url": url,
                                "cve": vuln.get('cve', ''),
                                "cwe": vuln.get('cwe', ''),
                                "owasp_category": "A06:2021 – Vulnerable and Outdated Components"
                            }
                            vulnerabilities.append(vulnerability)
                    
                    # Parse plugin vulnerabilities
                    if 'plugins' in wpscan_data:
                        for plugin_name, plugin_data in wpscan_data['plugins'].items():
                            if 'vulnerabilities' in plugin_data:
                                for vuln in plugin_data['vulnerabilities']:
                                    vulnerability = {
                                        "id": str(uuid.uuid4()),
                                        "type": "WordPress Plugin Vulnerability",
                                        "severity": self._map_wpscan_severity(vuln.get('severity', 'unknown')),
                                        "title": f"Vulnerability in {plugin_name} plugin",
                                        "description": vuln.get('description', ''),
                                        "solution": f"Update {plugin_name} plugin to latest version",
                                        "evidence": f"WPScan detected vulnerability in {plugin_name}",
                                        "url": url,
                                        "cve": vuln.get('cve', ''),
                                        "cwe": vuln.get('cwe', ''),
                                        "owasp_category": "A06:2021 – Vulnerable and Outdated Components"
                                    }
                                    vulnerabilities.append(vulnerability)
                    
                    # Parse theme vulnerabilities
                    if 'themes' in wpscan_data:
                        for theme_name, theme_data in wpscan_data['themes'].items():
                            if 'vulnerabilities' in theme_data:
                                for vuln in theme_data['vulnerabilities']:
                                    vulnerability = {
                                        "id": str(uuid.uuid4()),
                                        "type": "WordPress Theme Vulnerability",
                                        "severity": self._map_wpscan_severity(vuln.get('severity', 'unknown')),
                                        "title": f"Vulnerability in {theme_name} theme",
                                        "description": vuln.get('description', ''),
                                        "solution": f"Update {theme_name} theme to latest version",
                                        "evidence": f"WPScan detected vulnerability in {theme_name}",
                                        "url": url,
                                        "cve": vuln.get('cve', ''),
                                        "cwe": vuln.get('cwe', ''),
                                        "owasp_category": "A06:2021 – Vulnerable and Outdated Components"
                                    }
                                    vulnerabilities.append(vulnerability)
                
                except json.JSONDecodeError:
                    logger.warning("Failed to parse WPScan JSON output")
        
        except Exception as e:
            logger.warning(f"WPScan analysis failed: {e}")
        
        return vulnerabilities
    
    async def _check_wordpress_version(self, url: str) -> List[Dict]:
        """Check WordPress version and known vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check version from generator meta tag
            response = self.session.get(url, timeout=10)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            generator = soup.find('meta', {'name': 'generator'})
            if generator and 'wordpress' in generator.get('content', '').lower():
                version = generator.get('content', '')
                
                # Check for version disclosure
                vuln = {
                    "id": str(uuid.uuid4()),
                    "type": "Information Disclosure",
                    "severity": "Low",
                    "title": "WordPress version disclosed",
                    "description": f"WordPress version {version} is disclosed in HTML source",
                    "solution": "Remove or obfuscate version information",
                    "evidence": f"Generator meta tag: {version}",
                    "url": url,
                    "cwe": "CWE-200"
                }
                vulnerabilities.append(vuln)
        
        except Exception as e:
            logger.warning(f"WordPress version check failed: {e}")
        
        return vulnerabilities
    
    async def _check_plugins(self, url: str) -> List[Dict]:
        """Check for plugin vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check common plugin paths
            plugin_paths = [
                '/wp-content/plugins/',
                '/wp-json/wp/v2/plugins'
            ]
            
            for path in plugin_paths:
                try:
                    plugin_url = urljoin(url, path)
                    response = self.session.get(plugin_url, timeout=10)
                    
                    if response.status_code == 200:
                        # Check for directory listing
                        if 'Index of' in response.text or 'Parent Directory' in response.text:
                            vuln = {
                                "id": str(uuid.uuid4()),
                                "type": "Directory Listing",
                                "severity": "Medium",
                                "title": "Plugin directory listing enabled",
                                "description": f"Directory listing is enabled at {path}",
                                "solution": "Disable directory listing for plugin directories",
                                "evidence": f"Directory listing found at {plugin_url}",
                                "url": plugin_url,
                                "cwe": "CWE-548"
                            }
                            vulnerabilities.append(vuln)
                
                except Exception as e:
                    logger.warning(f"Plugin check failed for {path}: {e}")
        
        except Exception as e:
            logger.warning(f"Plugin vulnerability check failed: {e}")
        
        return vulnerabilities
    
    async def _check_themes(self, url: str) -> List[Dict]:
        """Check for theme vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check theme directory
            theme_url = urljoin(url, '/wp-content/themes/')
            response = self.session.get(theme_url, timeout=10)
            
            if response.status_code == 200:
                # Check for directory listing
                if 'Index of' in response.text or 'Parent Directory' in response.text:
                    vuln = {
                        "id": str(uuid.uuid4()),
                        "type": "Directory Listing",
                        "severity": "Medium",
                        "title": "Theme directory listing enabled",
                        "description": "Directory listing is enabled for theme directory",
                        "solution": "Disable directory listing for theme directories",
                        "evidence": f"Directory listing found at {theme_url}",
                        "url": theme_url,
                        "cwe": "CWE-548"
                    }
                    vulnerabilities.append(vuln)
        
        except Exception as e:
            logger.warning(f"Theme vulnerability check failed: {e}")
        
        return vulnerabilities
    
    async def _check_wordpress_files(self, url: str) -> List[Dict]:
        """Check for sensitive WordPress files"""
        vulnerabilities = []
        
        try:
            # Check for sensitive files
            sensitive_files = [
                '/wp-config.php',
                '/wp-config-sample.php',
                '/readme.html',
                '/license.txt',
                '/wp-admin/install.php',
                '/wp-admin/upgrade.php'
            ]
            
            for file_path in sensitive_files:
                try:
                    file_url = urljoin(url, file_path)
                    response = self.session.get(file_url, timeout=10)
                    
                    if response.status_code == 200:
                        vuln = {
                            "id": str(uuid.uuid4()),
                            "type": "Sensitive File Exposure",
                            "severity": "High" if 'config' in file_path else "Medium",
                            "title": f"Sensitive file accessible: {file_path}",
                            "description": f"Sensitive WordPress file is accessible: {file_path}",
                            "solution": "Restrict access to sensitive WordPress files",
                            "evidence": f"File accessible at {file_url}",
                            "url": file_url,
                            "cwe": "CWE-200"
                        }
                        vulnerabilities.append(vuln)
                
                except Exception as e:
                    logger.warning(f"File check failed for {file_path}: {e}")
        
        except Exception as e:
            logger.warning(f"WordPress file check failed: {e}")
        
        return vulnerabilities
    
    async def _check_user_enumeration(self, url: str) -> List[Dict]:
        """Check for WordPress user enumeration"""
        vulnerabilities = []
        
        try:
            # Check for user enumeration via author pages
            author_url = urljoin(url, '/?author=1')
            response = self.session.get(author_url, timeout=10)
            
            if response.status_code == 200 and 'author' in response.url.lower():
                vuln = {
                    "id": str(uuid.uuid4()),
                    "type": "User Enumeration",
                    "severity": "Low",
                    "title": "WordPress user enumeration possible",
                    "description": "WordPress allows user enumeration through author pages",
                    "solution": "Disable user enumeration or implement proper access controls",
                    "evidence": f"User enumeration possible via {author_url}",
                    "url": author_url,
                    "cwe": "CWE-200"
                }
                vulnerabilities.append(vuln)
        
        except Exception as e:
            logger.warning(f"User enumeration check failed: {e}")
        
        return vulnerabilities
    
    async def _check_xmlrpc(self, url: str) -> List[Dict]:
        """Check for XML-RPC vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Check if XML-RPC is enabled
            xmlrpc_url = urljoin(url, '/xmlrpc.php')
            response = self.session.get(xmlrpc_url, timeout=10)
            
            if response.status_code == 200 and 'xml' in response.text.lower():
                vuln = {
                    "id": str(uuid.uuid4()),
                    "type": "XML-RPC Enabled",
                    "severity": "Medium",
                    "title": "XML-RPC is enabled",
                    "description": "XML-RPC is enabled which can be used for brute force attacks",
                    "solution": "Disable XML-RPC if not needed or implement proper security controls",
                    "evidence": f"XML-RPC accessible at {xmlrpc_url}",
                    "url": xmlrpc_url,
                    "cwe": "CWE-307"
                }
                vulnerabilities.append(vuln)
        
        except Exception as e:
            logger.warning(f"XML-RPC check failed: {e}")
        
        return vulnerabilities
    
    async def _check_wp_config(self, url: str) -> List[Dict]:
        """Check for wp-config.php exposure"""
        vulnerabilities = []
        
        try:
            # Check if wp-config.php is accessible
            config_url = urljoin(url, '/wp-config.php')
            response = self.session.get(config_url, timeout=10)
            
            if response.status_code == 200 and 'db_name' in response.text:
                vuln = {
                    "id": str(uuid.uuid4()),
                    "type": "Configuration File Exposure",
                    "severity": "Critical",
                    "title": "wp-config.php is accessible",
                    "description": "WordPress configuration file is accessible and contains sensitive information",
                    "solution": "Restrict access to wp-config.php file",
                    "evidence": f"wp-config.php accessible at {config_url}",
                    "url": config_url,
                    "cwe": "CWE-200"
                }
                vulnerabilities.append(vuln)
        
        except Exception as e:
            logger.warning(f"wp-config.php check failed: {e}")
        
        return vulnerabilities
    
    def _map_wpscan_severity(self, severity: str) -> str:
        """Map WPScan severity to standard severity levels"""
        severity_map = {
            'critical': 'Critical',
            'high': 'High',
            'medium': 'Medium',
            'low': 'Low',
            'info': 'Info'
        }
        return severity_map.get(severity.lower(), 'Medium')
    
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
wordpress_scanner = WordPressScanner()

@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "service": "WordPress Scanner",
        "version": "2.0.0",
        "status": "running"
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "wordpress-scanner"}

@app.post("/scan")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Start a WordPress scan"""
    try:
        logger.info(f"Received WordPress scan request for {request.target}")
        
        # Start scan in background
        background_tasks.add_task(process_scan, request)
        
        return {
            "message": "WordPress scan started",
            "scan_id": request.scan_id,
            "target": request.target
        }
        
    except Exception as e:
        logger.error(f"Error starting WordPress scan: {e}")
        raise HTTPException(status_code=500, detail=str(e))

async def process_scan(request: ScanRequest):
    """Process scan in background and send results to API"""
    try:
        # Perform the scan
        result = await wordpress_scanner.scan_wordpress(request.target, request.config)
        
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
        logger.error(f"Background WordPress scan processing failed: {e}")
        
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

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
