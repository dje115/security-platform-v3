"""
Web Scanner Service
Specialized service for web application security scanning
"""

import asyncio
import json
import logging
import os
import subprocess
import uuid
from datetime import datetime
from typing import Dict, List, Optional, Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel
import httpx
import requests
from bs4 import BeautifulSoup

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(title="Web Scanner Service", version="2.0.0")

# Configuration
API_URL = os.getenv("API_URL", "http://localhost:8000")

# Pydantic models
class ScanRequest(BaseModel):
    scan_id: str
    target: str
    scan_type: str = "web"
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

class WebScanner:
    """Web application security scanner"""
    
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
    
    async def scan_website(self, target: str, config: Dict[str, Any] = None) -> ScanResult:
        """Perform comprehensive web security scan"""
        scan_id = f"web_{int(datetime.now().timestamp())}_{uuid.uuid4().hex[:8]}"
        
        try:
            logger.info(f"Starting web scan for {target}")
            
            # Normalize URL
            if not target.startswith(('http://', 'https://')):
                target = 'https://' + target
            
            # Perform various web security tests
            vulnerabilities = []
            vulnerabilities.extend(await self._check_ssl_security(target))
            vulnerabilities.extend(await self._check_security_headers(target))
            vulnerabilities.extend(await self._check_common_vulnerabilities(target))
            vulnerabilities.extend(await self._directory_enumeration(target))
            vulnerabilities.extend(await self._check_http_methods(target))
            vulnerabilities.extend(await self._technology_detection(target))
            vulnerabilities.extend(await self._check_sql_injection(target))
            vulnerabilities.extend(await self._check_xss(target))
            
            # Calculate risk score
            risk_score = self._calculate_risk_score(vulnerabilities)
            
            result = ScanResult(
                scan_id=scan_id,
                target=target,
                status="completed",
                devices_found=1,  # Web scan typically targets one site
                vulnerabilities_found=len(vulnerabilities),
                risk_score=risk_score,
                results={
                    "target": target,
                    "vulnerabilities": vulnerabilities,
                    "scan_timestamp": datetime.now().isoformat()
                }
            )
            
            logger.info(f"Web scan completed: {len(vulnerabilities)} vulnerabilities found")
            return result
            
        except Exception as e:
            logger.error(f"Web scan failed: {e}")
            return ScanResult(
                scan_id=scan_id,
                target=target,
                status="failed",
                error=str(e)
            )
    
    async def _check_ssl_security(self, url: str) -> List[Dict]:
        """Check SSL/TLS security"""
        vulnerabilities = []
        
        try:
            if url.startswith('https://'):
                # Use requests to check SSL
                response = self.session.get(url, timeout=10, verify=True)
                
                # Check for SSL issues
                if not response.url.startswith('https://'):
                    vuln = {
                        "id": str(uuid.uuid4()),
                        "type": "SSL/TLS Configuration",
                        "severity": "High",
                        "title": "HTTP redirect detected",
                        "description": "Site redirects from HTTPS to HTTP",
                        "solution": "Ensure all traffic is redirected to HTTPS",
                        "evidence": f"Redirected to: {response.url}",
                        "url": url,
                        "cwe": "CWE-319"
                    }
                    vulnerabilities.append(vuln)
        
        except requests.exceptions.SSLError as e:
            vuln = {
                "id": str(uuid.uuid4()),
                "type": "SSL/TLS Configuration",
                "severity": "High",
                "title": "SSL/TLS connection failed",
                "description": "Unable to establish secure SSL/TLS connection",
                "solution": "Verify SSL certificate configuration",
                "evidence": f"SSL Error: {str(e)}",
                "url": url,
                "cwe": "CWE-319"
            }
            vulnerabilities.append(vuln)
        except Exception as e:
            logger.warning(f"SSL check failed: {e}")
        
        return vulnerabilities
    
    async def _check_security_headers(self, url: str) -> List[Dict]:
        """Check for missing security headers"""
        vulnerabilities = []
        
        try:
            response = self.session.get(url, timeout=10)
            headers = {k.lower(): v for k, v in response.headers.items()}
            
            # Check for missing security headers
            security_headers = {
                "strict-transport-security": {
                    "severity": "Medium",
                    "description": "Missing HSTS header",
                    "solution": "Add Strict-Transport-Security header"
                },
                "x-frame-options": {
                    "severity": "Medium",
                    "description": "Missing X-Frame-Options header",
                    "solution": "Add X-Frame-Options header to prevent clickjacking"
                },
                "x-content-type-options": {
                    "severity": "Low",
                    "description": "Missing X-Content-Type-Options header",
                    "solution": "Add X-Content-Type-Options: nosniff header"
                },
                "x-xss-protection": {
                    "severity": "Low",
                    "description": "Missing X-XSS-Protection header",
                    "solution": "Add X-XSS-Protection header"
                },
                "content-security-policy": {
                    "severity": "Medium",
                    "description": "Missing Content Security Policy header",
                    "solution": "Add Content-Security-Policy header"
                }
            }
            
            for header, info in security_headers.items():
                if header not in headers:
                    vuln = {
                        "id": str(uuid.uuid4()),
                        "type": "Missing Security Header",
                        "severity": info["severity"],
                        "title": f"Missing {header.replace('-', ' ').title()} Header",
                        "description": info["description"],
                        "solution": info["solution"],
                        "evidence": f"HTTP response missing {header} header",
                        "url": url,
                        "cwe": "CWE-693"
                    }
                    vulnerabilities.append(vuln)
        
        except Exception as e:
            logger.warning(f"Security headers check failed: {e}")
        
        return vulnerabilities
    
    async def _check_common_vulnerabilities(self, url: str) -> List[Dict]:
        """Check for common web vulnerabilities using nikto"""
        vulnerabilities = []
        
        try:
            # Use nikto for web vulnerability scanning
            cmd = ["nikto", "-h", url, "-Format", "txt", "-timeout", "30"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if result.returncode == 0 and result.stdout:
                # Parse nikto output for vulnerabilities
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'OSVDB' in line or 'CVE' in line or 'vulnerable' in line.lower():
                        vuln = {
                            "id": str(uuid.uuid4()),
                            "type": "Web Application Vulnerability",
                            "severity": self._determine_severity_from_nikto(line),
                            "title": "Nikto scan finding",
                            "description": line.strip(),
                            "solution": "Review and address the issues identified by Nikto",
                            "evidence": f"Nikto output: {line.strip()}",
                            "url": url,
                            "cwe": "CWE-200"
                        }
                        vulnerabilities.append(vuln)
        
        except Exception as e:
            logger.warning(f"Common vulnerabilities check failed: {e}")
        
        return vulnerabilities
    
    async def _directory_enumeration(self, url: str) -> List[Dict]:
        """Perform directory enumeration"""
        vulnerabilities = []
        
        try:
            # Use gobuster for directory enumeration
            cmd = ["gobuster", "dir", "-u", url, "-w", "/usr/share/wordlists/dirb/common.txt", "-q", "-t", "10"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if result.returncode == 0 and result.stdout:
                # Check for sensitive directories
                sensitive_dirs = ['admin', 'backup', 'config', 'database', 'logs', 'test', 'dev', 'staging']
                found_dirs = []
                
                for line in result.stdout.split('\n'):
                    for sensitive_dir in sensitive_dirs:
                        if sensitive_dir in line.lower():
                            found_dirs.append(sensitive_dir)
                
                if found_dirs:
                    vuln = {
                        "id": str(uuid.uuid4()),
                        "type": "Directory Enumeration",
                        "severity": "Low",
                        "title": "Sensitive directories discovered",
                        "description": f"Found potentially sensitive directories: {', '.join(found_dirs)}",
                        "solution": "Review and secure discovered directories",
                        "evidence": f"Gobuster found: {', '.join(found_dirs)}",
                        "url": url,
                        "cwe": "CWE-538"
                    }
                    vulnerabilities.append(vuln)
        
        except Exception as e:
            logger.warning(f"Directory enumeration failed: {e}")
        
        return vulnerabilities
    
    async def _check_http_methods(self, url: str) -> List[Dict]:
        """Check for dangerous HTTP methods"""
        vulnerabilities = []
        
        try:
            # Check for OPTIONS method
            response = self.session.options(url, timeout=10)
            allowed_methods = response.headers.get('Allow', '').split(',')
            
            dangerous_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT']
            found_dangerous = [method.strip() for method in allowed_methods if method.strip() in dangerous_methods]
            
            if found_dangerous:
                vuln = {
                    "id": str(uuid.uuid4()),
                    "type": "HTTP Method Exposure",
                    "severity": "Medium",
                    "title": "Dangerous HTTP methods enabled",
                    "description": f"Server allows dangerous HTTP methods: {', '.join(found_dangerous)}",
                    "solution": "Disable unnecessary HTTP methods",
                    "evidence": f"Allowed methods: {', '.join(allowed_methods)}",
                    "url": url,
                    "cwe": "CWE-200"
                }
                vulnerabilities.append(vuln)
        
        except Exception as e:
            logger.warning(f"HTTP methods check failed: {e}")
        
        return vulnerabilities
    
    async def _technology_detection(self, url: str) -> List[Dict]:
        """Detect web technologies and versions"""
        vulnerabilities = []
        
        try:
            # Use whatweb for technology detection
            cmd = ["whatweb", url, "--log-brief=/dev/stdout"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout:
                # Parse whatweb output for version information
                lines = result.stdout.split('\n')
                for line in lines:
                    if '[' in line and ']' in line:
                        # Extract technology and version info
                        tech_info = line.strip()
                        vuln = {
                            "id": str(uuid.uuid4()),
                            "type": "Information Disclosure",
                            "severity": "Low",
                            "title": "Technology information disclosed",
                            "description": f"Server technology information is disclosed: {tech_info}",
                            "solution": "Hide server information in HTTP headers",
                            "evidence": f"Whatweb detected: {tech_info}",
                            "url": url,
                            "cwe": "CWE-200"
                        }
                        vulnerabilities.append(vuln)
                        break  # Only report once
        
        except Exception as e:
            logger.warning(f"Technology detection failed: {e}")
        
        return vulnerabilities
    
    async def _check_sql_injection(self, url: str) -> List[Dict]:
        """Basic SQL injection check"""
        vulnerabilities = []
        
        try:
            # Simple SQL injection test
            test_payloads = ["'", "1' OR '1'='1", "'; DROP TABLE users; --"]
            
            for payload in test_payloads:
                test_url = f"{url}?id={payload}"
                response = self.session.get(test_url, timeout=10)
                
                # Check for SQL error messages
                error_indicators = [
                    "mysql_fetch_array",
                    "ORA-01756",
                    "Microsoft OLE DB Provider",
                    "SQLServer JDBC Driver",
                    "PostgreSQL query failed",
                    "Warning: mysql_",
                    "valid MySQL result",
                    "MySqlClient.",
                    "SQL syntax"
                ]
                
                for indicator in error_indicators:
                    if indicator.lower() in response.text.lower():
                        vuln = {
                            "id": str(uuid.uuid4()),
                            "type": "SQL Injection",
                            "severity": "Critical",
                            "title": "Potential SQL injection vulnerability",
                            "description": "Application may be vulnerable to SQL injection attacks",
                            "solution": "Use parameterized queries and input validation",
                            "evidence": f"SQL error detected with payload: {payload}",
                            "url": test_url,
                            "cwe": "CWE-89",
                            "owasp_category": "A03:2021 – Injection"
                        }
                        vulnerabilities.append(vuln)
                        break
        
        except Exception as e:
            logger.warning(f"SQL injection check failed: {e}")
        
        return vulnerabilities
    
    async def _check_xss(self, url: str) -> List[Dict]:
        """Basic XSS check"""
        vulnerabilities = []
        
        try:
            # Simple XSS test
            test_payload = "<script>alert('XSS')</script>"
            test_url = f"{url}?search={test_payload}"
            response = self.session.get(test_url, timeout=10)
            
            # Check if payload is reflected in response
            if test_payload in response.text:
                vuln = {
                    "id": str(uuid.uuid4()),
                    "type": "Cross-Site Scripting (XSS)",
                    "severity": "High",
                    "title": "Potential XSS vulnerability",
                    "description": "Input validation may be insufficient to prevent XSS attacks",
                    "solution": "Implement proper input validation and output encoding",
                    "evidence": f"XSS payload reflected in response: {test_payload}",
                    "url": test_url,
                    "cwe": "CWE-79",
                    "owasp_category": "A03:2021 – Injection"
                }
                vulnerabilities.append(vuln)
        
        except Exception as e:
            logger.warning(f"XSS check failed: {e}")
        
        return vulnerabilities
    
    def _determine_severity_from_nikto(self, output: str) -> str:
        """Determine severity from nikto output"""
        output_lower = output.lower()
        if any(word in output_lower for word in ['critical', 'high', 'exploit']):
            return "High"
        elif any(word in output_lower for word in ['medium', 'warning']):
            return "Medium"
        else:
            return "Low"
    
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
web_scanner = WebScanner()

@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "service": "Web Scanner",
        "version": "2.0.0",
        "status": "running"
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "web-scanner"}

@app.post("/scan")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Start a web scan"""
    try:
        logger.info(f"Received web scan request for {request.target}")
        
        # Start scan in background
        background_tasks.add_task(process_scan, request)
        
        return {
            "message": "Web scan started",
            "scan_id": request.scan_id,
            "target": request.target
        }
        
    except Exception as e:
        logger.error(f"Error starting web scan: {e}")
        raise HTTPException(status_code=500, detail=str(e))

async def process_scan(request: ScanRequest):
    """Process scan in background and send results to API"""
    try:
        # Perform the scan
        result = await web_scanner.scan_website(request.target, request.config)
        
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
        logger.error(f"Background web scan processing failed: {e}")
        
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
