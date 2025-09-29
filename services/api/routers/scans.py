"""
Scans router for managing security scans
"""

import os
import json
import httpx
import logging
from typing import Dict, List, Optional, Any
from fastapi import APIRouter, Depends, HTTPException, status, Query, Header
from sqlalchemy.orm import Session
from sqlalchemy import desc
from datetime import datetime
from pydantic import BaseModel

from database import get_db
from models import Scan, Vulnerability, User
from routers.auth import get_current_user

# Configure logging
logger = logging.getLogger(__name__)

router = APIRouter()

# Scan execution mapping
SCANNER_SERVICES = {
    "network": "http://network-scanner:8001",
    "web": "http://web-scanner:8001",
    "wordpress": "http://wordpress-scanner:8001",
    "blackarch": "http://blackarch-scanner:8001"
}

async def execute_scan(scan_id: int, scan_type: str, target: str, config: Dict[str, Any]):
    """Execute a scan by calling the appropriate scanner service"""
    
    logger.info(f"Starting scan execution for scan_id={scan_id}, type={scan_type}, target={target}")
    
    # Update scan status to running
    from database import SessionLocal
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = "running"
            scan.started_at = datetime.now()
            db.commit()
            logger.info(f"Updated scan {scan_id} status to running")
        else:
            logger.error(f"Scan {scan_id} not found in database")
    finally:
        db.close()
    
    # Determine which scanner service to call
    if scan_type not in SCANNER_SERVICES:
        raise ValueError(f"Unsupported scan type: {scan_type}")
    
    scanner_url = SCANNER_SERVICES[scan_type]
    
    # Prepare scan request based on scanner type
    if scan_type == "blackarch":
        scan_request = {
            "scan_id": str(scan_id),
            "target": target,
            "scan_type": scan_type,
            "options": config
        }
    else:
        # For network, web, wordpress scanners
        scan_request = {
            "scan_id": str(scan_id),
            "target": target,
            "scan_type": scan_type,
            "config": config
        }
    
    try:
        async with httpx.AsyncClient(timeout=300.0) as client:
            response = await client.post(
                f"{scanner_url}/scan",
                json=scan_request
            )
            
            if response.status_code == 200:
                # Scan started successfully
                result = response.json()
                logger.info(f"Scan {scan_id} started successfully: {result}")
            else:
                raise Exception(f"Scanner service returned status {response.status_code}: {response.text}")
                
    except httpx.TimeoutException:
        raise Exception("Scanner service timeout")
    except httpx.ConnectError:
        raise Exception(f"Could not connect to scanner service at {scanner_url}")
    except Exception as e:
        # Update scan status to failed
        db = SessionLocal()
        try:
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan:
                scan.status = "failed"
                scan.error_message = str(e)
                db.commit()
        finally:
            db.close()
        raise

# Pydantic models
class ScanResponse(BaseModel):
    id: int
    scan_id: str
    name: str
    target: str
    scan_type: str
    status: str
    devices_found: int
    vulnerabilities_found: int
    risk_score: float
    created_at: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    error_message: Optional[str]

class ScanDetailedResponse(BaseModel):
    id: int
    scan_id: str
    name: str
    target: str
    scan_type: str
    status: str
    devices_found: int
    vulnerabilities_found: int
    risk_score: float
    created_at: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    error_message: Optional[str]
    scan_results: Dict[str, Any]
    open_ports: List[Dict[str, Any]]
    services_detected: List[Dict[str, Any]]
    vulnerabilities_detected: List[Dict[str, Any]]
    network_topology: Dict[str, Any]
    risk_assessment: Dict[str, Any]

class ScanCreate(BaseModel):
    name: str
    target: str
    scan_type: str  # network, web, wordpress, blackarch
    config: Optional[Dict[str, Any]] = None

class ScanUpdate(BaseModel):
    name: Optional[str] = None
    config: Optional[Dict[str, Any]] = None

class ScansListResponse(BaseModel):
    scans: List[ScanResponse]
    total: int
    page: int
    size: int

@router.get("/debug")
async def debug_scans(db: Session = Depends(get_db)):
    """Debug endpoint to check scan status - no auth required"""
    scans = db.query(Scan).order_by(desc(Scan.created_at)).limit(5).all()
    return {
        "total_scans": db.query(Scan).count(),
        "recent_scans": [
            {
                "id": scan.id,
                "scan_id": scan.scan_id,
                "name": scan.name,
                "status": scan.status,
                "created_at": scan.created_at.isoformat(),
                "error_message": scan.error_message
            }
            for scan in scans
        ]
    }

@router.get("/", response_model=ScansListResponse)
async def get_scans(
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=100),
    scan_type: Optional[str] = None,
    status: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get all scans for the current user"""
    
    query = db.query(Scan).filter(Scan.user_id == current_user.id)
    
    if scan_type:
        query = query.filter(Scan.scan_type == scan_type)
    
    if status:
        query = query.filter(Scan.status == status)
    
    scans = query.order_by(desc(Scan.created_at)).offset((page - 1) * size).limit(size).all()
    total_count = query.count()
    
    print(f"DEBUG: Found {len(scans)} scans, total: {total_count}")
    for scan in scans:
        print(f"DEBUG: Scan {scan.id}: {scan.name} - {scan.status}")
    
    # Convert SQLAlchemy objects to ScanResponse objects
    scans_data = []
    for scan in scans:
        scan_response = ScanResponse(
            id=scan.id,
            scan_id=scan.scan_id,
            name=scan.name,
            target=scan.target,
            scan_type=scan.scan_type,
            status=scan.status,
            devices_found=scan.devices_found or 0,
            vulnerabilities_found=scan.vulnerabilities_found or 0,
            risk_score=scan.risk_score or 0.0,
            created_at=scan.created_at,
            started_at=scan.started_at,
            completed_at=scan.completed_at,
            error_message=scan.error_message
        )
        scans_data.append(scan_response)
    
    return ScansListResponse(
        scans=scans_data,
        total=total_count,
        page=page,
        size=size
    )

@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get a specific scan by ID"""
    
    scan = db.query(Scan).filter(
        Scan.id == scan_id,
        Scan.user_id == current_user.id
    ).first()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    return scan

@router.get("/{scan_id}/detailed", response_model=ScanDetailedResponse)
async def get_scan_detailed(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get detailed scan results including parsed data"""
    
    scan = db.query(Scan).filter(
        Scan.id == scan_id,
        Scan.user_id == current_user.id
    ).first()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    # Load scan results from file
    scan_results = {}
    open_ports = []
    services_detected = []
    vulnerabilities_detected = []
    network_topology = {}
    risk_assessment = {}
    
    try:
        # Try to load scan results from file
        scan_file_path = f"/app/data/scans/scan_{scan.scan_id}.json"
        if os.path.exists(scan_file_path):
            with open(scan_file_path, 'r') as f:
                scan_results = json.load(f)
                
            # Parse scan results based on scan type
            open_ports, services_detected, vulnerabilities_detected = _parse_scan_results(
                scan_results, scan.scan_type
            )
            
            # Generate network topology
            network_topology = _generate_network_topology(scan_results, scan.target)
            
            # Generate risk assessment
            risk_assessment = _generate_risk_assessment(
                open_ports, services_detected, vulnerabilities_detected, scan.risk_score
            )
            
    except Exception as e:
        # If file doesn't exist or can't be parsed, return empty results
        scan_results = {"error": f"Could not load scan results: {str(e)}"}
    
    return ScanDetailedResponse(
        id=scan.id,
        scan_id=scan.scan_id,
        name=scan.name,
        target=scan.target,
        scan_type=scan.scan_type,
        status=scan.status,
        devices_found=scan.devices_found,
        vulnerabilities_found=scan.vulnerabilities_found,
        risk_score=scan.risk_score,
        created_at=scan.created_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        error_message=scan.error_message,
        scan_results=scan_results,
        open_ports=open_ports,
        services_detected=services_detected,
        vulnerabilities_detected=vulnerabilities_detected,
        network_topology=network_topology,
        risk_assessment=risk_assessment
    )

@router.get("/{scan_id}/service")
async def get_scan_service(
    scan_id: int,
    db: Session = Depends(get_db)
):
    """Get scan data for service-to-service communication (no auth required)"""
    
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    # Load scan results from file
    scan_results = {}
    try:
        scan_file_path = f"/app/data/scans/scan_{scan.scan_id}.json"
        if os.path.exists(scan_file_path):
            with open(scan_file_path, 'r') as f:
                scan_results = json.load(f)
    except Exception as e:
        scan_results = {"error": f"Could not load scan results: {str(e)}"}
    
    return {
        "scan": {
            "id": scan.id,
            "scan_id": scan.scan_id,
            "name": scan.name,
            "target": scan.target,
            "scan_type": scan.scan_type,
            "status": scan.status,
            "devices_found": scan.devices_found,
            "vulnerabilities_found": scan.vulnerabilities_found,
            "risk_score": scan.risk_score,
            "created_at": scan.created_at.isoformat(),
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None
        },
        "scan_results": scan_results
    }

@router.post("/", response_model=ScanResponse)
async def create_scan(
    scan: ScanCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Create a new scan"""
    
    print(f"DEBUG: Creating scan: name={scan.name}, type={scan.scan_type}, target={scan.target}")
    logger.info(f"Creating scan: name={scan.name}, type={scan.scan_type}, target={scan.target}")
    
    # Generate unique scan ID
    scan_id = f"{int(datetime.now().timestamp())}_{hash(scan.target + scan.scan_type) % 100000000:08x}"
    
    # Create scan record
    db_scan = Scan(
        scan_id=scan_id,
        name=scan.name,
        target=scan.target,
        scan_type=scan.scan_type,
        user_id=current_user.id,
        config=scan.config or {},
        status="pending"
    )
    
    db.add(db_scan)
    db.commit()
    db.refresh(db_scan)
    
    # Trigger actual scan execution
    try:
        logger.info(f"About to execute scan {db_scan.id}")
        await execute_scan(db_scan.id, scan.scan_type, scan.target, scan.config or {})
        logger.info(f"Scan execution completed for {db_scan.id}")
    except Exception as e:
        logger.error(f"Scan execution failed for {db_scan.id}: {str(e)}")
        # Update scan status to failed
        db_scan.status = "failed"
        db_scan.error_message = str(e)
        db.commit()
        # Don't raise the exception - let the scan be created but marked as failed
        logger.info(f"Scan {db_scan.id} marked as failed due to execution error")
    
    return db_scan

@router.put("/{scan_id}", response_model=ScanResponse)
async def update_scan(
    scan_id: int,
    scan_update: ScanUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Update a scan"""
    
    scan = db.query(Scan).filter(
        Scan.id == scan_id,
        Scan.user_id == current_user.id
    ).first()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    if scan_update.name is not None:
        scan.name = scan_update.name
    
    if scan_update.config is not None:
        scan.config = scan_update.config
    
    db.commit()
    db.refresh(scan)
    
    return scan

@router.post("/{scan_id}/results")
async def update_scan_results(
    scan_id: int,
    results: Dict[str, Any],
    db: Session = Depends(get_db)
):
    """Update scan results (called by scanner services)"""
    
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    # Update scan with results
    scan.status = results.get("status", "completed")
    scan.devices_found = results.get("devices_found", 0)
    scan.vulnerabilities_found = results.get("vulnerabilities_found", 0)
    scan.risk_score = results.get("risk_score", 0.0)
    scan.completed_at = datetime.now()
    
    if results.get("error"):
        scan.error_message = results.get("error")
        scan.status = "failed"
    
    # Save scan results to file
    try:
        scan_file_path = f"/app/data/scans/scan_{scan.scan_id}.json"
        os.makedirs(os.path.dirname(scan_file_path), exist_ok=True)
        with open(scan_file_path, 'w') as f:
            json.dump(results, f, indent=2, default=str)
    except Exception as e:
        logger.error(f"Failed to save scan results: {e}")
    
    db.commit()
    
    logger.info(f"Updated scan {scan_id} with results: status={scan.status}, devices={scan.devices_found}, vulnerabilities={scan.vulnerabilities_found}")
    
    return {"message": "Scan results updated successfully"}

@router.get("/{scan_id}/ai-analysis")
async def get_ai_analysis(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get AI analysis for a scan"""
    
    scan = db.query(Scan).filter(
        Scan.id == scan_id,
        Scan.user_id == current_user.id
    ).first()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    # Load scan results from file
    scan_results = {}
    try:
        scan_file_path = f"/app/data/scans/scan_{scan.scan_id}.json"
        if os.path.exists(scan_file_path):
            with open(scan_file_path, 'r') as f:
                scan_results = json.load(f)
    except Exception as e:
        logger.error(f"Failed to load scan results: {e}")
    
    # Prepare data for AI analysis
    vulnerabilities = []
    if "results" in scan_results:
        results = scan_results["results"]
        if "scan_results" in results:
            for host, host_data in results["scan_results"].items():
                if "vulnerabilities" in host_data:
                    for vuln in host_data["vulnerabilities"]:
                        vulnerabilities.append({
                            "title": vuln.get("title", "Unknown Vulnerability"),
                            "severity": vuln.get("severity", "Medium"),
                            "description": vuln.get("description", ""),
                            "cve_id": vuln.get("cve"),
                            "evidence": vuln.get("evidence", "")
                        })
    
    # Call AI advisor service
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            # Prepare risk analysis request
            risk_request = {
                "risk_score": scan.risk_score,
                "vulnerabilities": vulnerabilities,
                "scan_data": {
                    "target": scan.target,
                    "scan_type": scan.scan_type,
                    "devices_found": scan.devices_found,
                    "vulnerabilities_found": scan.vulnerabilities_found
                },
                "business_context": "General business environment"
            }
            
            response = await client.post(
                "http://ai-advisor:8001/analyze-risk",
                json=risk_request
            )
            
            if response.status_code == 200:
                ai_analysis = response.json()
                return ai_analysis
            else:
                logger.error(f"AI advisor returned status {response.status_code}: {response.text}")
                return _get_fallback_analysis(scan.risk_score, vulnerabilities)
                
    except Exception as e:
        logger.error(f"AI analysis failed: {e}")
        return _get_fallback_analysis(scan.risk_score, vulnerabilities)

def _get_fallback_analysis(risk_score: float, vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Get fallback analysis when AI is not available"""
    
    if risk_score >= 8:
        risk_level = "Critical"
        interpretation = "Immediate action required. Multiple high-severity vulnerabilities pose significant risk."
        impact = "System compromise, data breach, and service disruption are likely."
        priority = "Immediate"
    elif risk_score >= 6:
        risk_level = "High"
        interpretation = "Significant security concerns that require prompt attention."
        impact = "Potential for system compromise and data exposure."
        priority = "High"
    elif risk_score >= 4:
        risk_level = "Medium"
        interpretation = "Moderate security issues that should be addressed in the next security cycle."
        impact = "Limited potential for exploitation but should be monitored."
        priority = "Medium"
    else:
        risk_level = "Low"
        interpretation = "Minimal security concerns with good overall security posture."
        impact = "Low likelihood of successful exploitation."
        priority = "Low"
    
    return {
        "risk_interpretation": f"Risk Level: {risk_level}. {interpretation}",
        "real_world_impact": impact,
        "business_implications": f"Business impact varies based on {risk_level.lower()} risk level and system criticality.",
        "threat_scenarios": [
            f"Potential {risk_level.lower()} risk exploitation scenarios",
            "Attack vectors based on identified vulnerabilities",
            "Business disruption possibilities"
        ],
        "mitigation_priority": priority,
        "ai_model_used": "fallback"
    }

@router.get("/{scan_id}/ai-analysis/service")
async def get_ai_analysis_service(
    scan_id: int,
    x_service_token: str = Header(None),
    db: Session = Depends(get_db)
):
    """Get AI analysis for a scan (service endpoint)"""
    
    # Verify service token
    expected_token = os.getenv("SERVICE_TOKEN", "service-token-123")
    if x_service_token != expected_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid service token"
        )
    
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    # Load scan results from file
    scan_results = {}
    try:
        scan_file_path = f"/app/data/scans/scan_{scan.scan_id}.json"
        if os.path.exists(scan_file_path):
            with open(scan_file_path, 'r') as f:
                scan_results = json.load(f)
    except Exception as e:
        logger.error(f"Failed to load scan results: {e}")
    
    # Prepare data for AI analysis
    vulnerabilities = []
    if "results" in scan_results:
        results = scan_results["results"]
        if "scan_results" in results:
            for host, host_data in results["scan_results"].items():
                if "vulnerabilities" in host_data:
                    for vuln in host_data["vulnerabilities"]:
                        vulnerabilities.append({
                            "title": vuln.get("title", "Unknown Vulnerability"),
                            "severity": vuln.get("severity", "Medium"),
                            "description": vuln.get("description", ""),
                            "cve_id": vuln.get("cve"),
                            "evidence": vuln.get("evidence", "")
                        })
    
    # Call AI advisor service
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            # Prepare risk analysis request
            risk_request = {
                "risk_score": scan.risk_score,
                "vulnerabilities": vulnerabilities,
                "scan_data": {
                    "target": scan.target,
                    "scan_type": scan.scan_type,
                    "devices_found": scan.devices_found,
                    "vulnerabilities_found": scan.vulnerabilities_found
                },
                "business_context": "General business environment"
            }
            
            response = await client.post(
                "http://ai-advisor:8001/analyze-risk",
                json=risk_request
            )
            
            if response.status_code == 200:
                ai_analysis = response.json()
                return ai_analysis
            else:
                logger.error(f"AI advisor returned status {response.status_code}: {response.text}")
                return _get_fallback_analysis(scan.risk_score, vulnerabilities)
                
    except Exception as e:
        logger.error(f"AI analysis failed: {e}")
        return _get_fallback_analysis(scan.risk_score, vulnerabilities)

@router.delete("/{scan_id}")
async def delete_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete a scan"""
    
    scan = db.query(Scan).filter(
        Scan.id == scan_id,
        Scan.user_id == current_user.id
    ).first()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    # Delete associated scan file
    try:
        scan_file_path = f"/app/data/scans/scan_{scan.scan_id}.json"
        if os.path.exists(scan_file_path):
            os.remove(scan_file_path)
    except Exception:
        pass  # Ignore file deletion errors
    
    db.delete(scan)
    db.commit()
    
    return {"message": "Scan deleted successfully"}

def _parse_scan_results(scan_results: Dict[str, Any], scan_type: str) -> tuple:
    """Parse scan results to extract structured data"""
    
    open_ports = []
    services_detected = []
    vulnerabilities_detected = []
    
    try:
        if scan_type == "network" and "network_scan" in scan_results:
            network_scan = scan_results["network_scan"]
            
            # Parse masscan results
            if "masscan_scan" in network_scan and network_scan["masscan_scan"].get("success"):
                stdout = network_scan["masscan_scan"].get("stdout", "")
                for line in stdout.split('\n'):
                    if "Discovered open port" in line:
                        # Parse line like: "Discovered open port 80/tcp on 192.168.1.1"
                        parts = line.split()
                        if len(parts) >= 4:
                            port_info = parts[3].split('/')
                            if len(port_info) == 2:
                                port = int(port_info[0])
                                protocol = port_info[1]
                                ip = parts[5]
                                
                                open_ports.append({
                                    "port": port,
                                    "protocol": protocol,
                                    "ip": ip,
                                    "state": "open",
                                    "service": _get_common_service(port)
                                })
            
            # Parse nmap results if available
            if "nmap_scan" in network_scan and network_scan["nmap_scan"].get("success"):
                # TODO: Parse nmap XML output for more detailed service detection
                pass
        
        elif scan_type == "web" and "web_scan" in scan_results:
            web_scan = scan_results["web_scan"]
            
            # Parse web scan results
            for tool, result in web_scan.items():
                if result.get("success") and result.get("stdout"):
                    # Parse tool-specific output
                    if tool == "nikto_scan":
                        vulnerabilities_detected.extend(_parse_nikto_output(result["stdout"]))
                    elif tool == "sqlmap_scan":
                        vulnerabilities_detected.extend(_parse_sqlmap_output(result["stdout"]))
        
        # Generate service detection from open ports
        for port_info in open_ports:
            service = port_info.get("service")
            if service and service != "unknown":
                services_detected.append({
                    "port": port_info["port"],
                    "protocol": port_info["protocol"],
                    "service": service,
                    "version": "unknown",
                    "state": "open"
                })
        
    except Exception as e:
        # If parsing fails, return empty lists
        pass
    
    return open_ports, services_detected, vulnerabilities_detected

def _get_common_service(port: int) -> str:
    """Get common service name for port"""
    common_ports = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
        80: "http", 110: "pop3", 143: "imap", 443: "https", 993: "imaps",
        995: "pop3s", 3389: "rdp", 5432: "postgresql", 3306: "mysql",
        6379: "redis", 27017: "mongodb", 8080: "http-alt", 8443: "https-alt"
    }
    return common_ports.get(port, "unknown")

def _parse_nikto_output(stdout: str) -> List[Dict[str, Any]]:
    """Parse Nikto scan output"""
    vulnerabilities = []
    # TODO: Implement Nikto output parsing
    return vulnerabilities

def _parse_sqlmap_output(stdout: str) -> List[Dict[str, Any]]:
    """Parse SQLMap scan output"""
    vulnerabilities = []
    # TODO: Implement SQLMap output parsing
    return vulnerabilities

def _generate_network_topology(scan_results: Dict[str, Any], target: str) -> Dict[str, Any]:
    """Generate network topology information"""
    
    topology = {
        "target": target,
        "devices": [],
        "connections": [],
        "subnets": []
    }
    
    try:
        # Extract devices from scan results
        if "network_scan" in scan_results:
            network_scan = scan_results["network_scan"]
            
            # Extract IP addresses from masscan output
            if "masscan_scan" in network_scan and network_scan["masscan_scan"].get("success"):
                stdout = network_scan["masscan_scan"].get("stdout", "")
                ips = set()
                for line in stdout.split('\n'):
                    if "Discovered open port" in line:
                        parts = line.split()
                        if len(parts) >= 6:
                            ip = parts[5]
                            ips.add(ip)
                
                for ip in ips:
                    topology["devices"].append({
                        "ip": ip,
                        "type": "host",
                        "status": "up",
                        "ports": []
                    })
    
    except Exception:
        pass
    
    return topology

def _generate_risk_assessment(
    open_ports: List[Dict[str, Any]], 
    services_detected: List[Dict[str, Any]], 
    vulnerabilities_detected: List[Dict[str, Any]], 
    risk_score: float
) -> Dict[str, Any]:
    """Generate risk assessment based on scan results"""
    
    # Calculate risk factors
    high_risk_ports = [22, 23, 21, 3389, 5432, 3306]  # SSH, Telnet, FTP, RDP, PostgreSQL, MySQL
    medium_risk_ports = [80, 443, 8080, 8443]  # HTTP, HTTPS variants
    
    high_risk_count = sum(1 for port_info in open_ports if port_info["port"] in high_risk_ports)
    medium_risk_count = sum(1 for port_info in open_ports if port_info["port"] in medium_risk_ports)
    
    # Determine overall risk level
    if risk_score >= 8 or high_risk_count >= 3:
        risk_level = "Critical"
    elif risk_score >= 6 or high_risk_count >= 2 or len(vulnerabilities_detected) > 0:
        risk_level = "High"
    elif risk_score >= 4 or high_risk_count >= 1 or medium_risk_count >= 3:
        risk_level = "Medium"
    else:
        risk_level = "Low"
    
    return {
        "overall_risk_level": risk_level,
        "risk_score": risk_score,
        "risk_factors": {
            "high_risk_ports": high_risk_count,
            "medium_risk_ports": medium_risk_count,
            "vulnerabilities_found": len(vulnerabilities_detected),
            "services_exposed": len(services_detected)
        },
        "recommendations": _generate_recommendations(open_ports, services_detected, vulnerabilities_detected)
    }

def _generate_recommendations(
    open_ports: List[Dict[str, Any]], 
    services_detected: List[Dict[str, Any]], 
    vulnerabilities_detected: List[Dict[str, Any]]
) -> List[str]:
    """Generate security recommendations"""
    
    recommendations = []
    
    # Port-based recommendations
    for port_info in open_ports:
        port = port_info["port"]
        if port == 22:  # SSH
            recommendations.append("Ensure SSH is configured securely with key-based authentication")
        elif port == 23:  # Telnet
            recommendations.append("Consider disabling Telnet and using SSH instead")
        elif port == 21:  # FTP
            recommendations.append("Use SFTP or FTPS instead of unencrypted FTP")
        elif port == 3389:  # RDP
            recommendations.append("Secure RDP access with strong authentication and network restrictions")
        elif port in [5432, 3306]:  # Database ports
            recommendations.append("Restrict database access to authorized networks only")
        elif port in [80, 8080]:  # HTTP
            recommendations.append("Consider redirecting HTTP to HTTPS for secure communication")
    
    # General recommendations
    if len(open_ports) > 10:
        recommendations.append("Consider reducing the number of open ports to minimize attack surface")
    
    if len(vulnerabilities_detected) > 0:
        recommendations.append("Address identified vulnerabilities promptly")
    
    return recommendations
