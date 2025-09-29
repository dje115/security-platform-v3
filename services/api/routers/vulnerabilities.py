"""
Vulnerabilities router for managing security findings
"""

from typing import List, Optional
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from pydantic import BaseModel

from database import get_db
from models import Vulnerability, Scan, User
from routers.auth import get_current_user

router = APIRouter()

# Pydantic models
class VulnerabilityResponse(BaseModel):
    id: int
    scan_id: int
    vulnerability_id: str
    title: str
    description: Optional[str]
    severity: str
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    cve_id: Optional[str]
    cwe_id: Optional[str]
    port: Optional[int]
    service: Optional[str]
    protocol: Optional[str]
    url: Optional[str]
    evidence: Optional[str]
    solution: Optional[str]
    references: Optional[dict]
    owasp_category: Optional[str]
    compliance_frameworks: Optional[dict]
    discovered_at: str
    verified_at: Optional[str]
    status: str
    verified: bool

class VulnerabilityListResponse(BaseModel):
    vulnerabilities: List[VulnerabilityResponse]
    total: int
    page: int
    size: int

class VulnerabilityUpdate(BaseModel):
    status: Optional[str] = None
    verified: Optional[bool] = None

@router.get("/", response_model=VulnerabilityListResponse)
async def get_vulnerabilities(
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=100),
    scan_id: Optional[int] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    cve_id: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get list of vulnerabilities"""
    
    # Build query with user's scans only
    query = db.query(Vulnerability).join(Scan).filter(Scan.user_id == current_user.id)
    
    if scan_id:
        query = query.filter(Vulnerability.scan_id == scan_id)
    
    if severity:
        query = query.filter(Vulnerability.severity == severity)
    
    if status:
        query = query.filter(Vulnerability.status == status)
    
    if cve_id:
        query = query.filter(Vulnerability.cve_id == cve_id)
    
    total = query.count()
    vulnerabilities = query.order_by(Vulnerability.discovered_at.desc()).offset((page - 1) * size).limit(size).all()
    
    # Convert SQLAlchemy objects to Pydantic models
    vulnerability_responses = []
    for vuln in vulnerabilities:
        vulnerability_responses.append(VulnerabilityResponse(
            id=vuln.id,
            scan_id=vuln.scan_id,
            vulnerability_id=vuln.vulnerability_id,
            title=vuln.title,
            description=vuln.description,
            severity=vuln.severity,
            cvss_score=vuln.cvss_score,
            cvss_vector=vuln.cvss_vector,
            cve_id=vuln.cve_id,
            cwe_id=vuln.cwe_id,
            port=vuln.port,
            service=vuln.service,
            protocol=vuln.protocol,
            url=vuln.url,
            evidence=vuln.evidence,
            solution=vuln.solution,
            references=vuln.references,
            owasp_category=vuln.owasp_category,
            compliance_frameworks=vuln.compliance_frameworks,
            discovered_at=vuln.discovered_at.isoformat() if vuln.discovered_at else "",
            verified_at=vuln.verified_at.isoformat() if vuln.verified_at else None,
            status=vuln.status,
            verified=vuln.verified
        ))
    
    return VulnerabilityListResponse(
        vulnerabilities=vulnerability_responses,
        total=total,
        page=page,
        size=size
    )

@router.get("/{vulnerability_id}", response_model=VulnerabilityResponse)
async def get_vulnerability(
    vulnerability_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get specific vulnerability details"""
    
    vulnerability = db.query(Vulnerability).join(Scan).filter(
        Vulnerability.id == vulnerability_id,
        Scan.user_id == current_user.id
    ).first()
    
    if not vulnerability:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found"
        )
    
    return VulnerabilityResponse(
        id=vulnerability.id,
        scan_id=vulnerability.scan_id,
        vulnerability_id=vulnerability.vulnerability_id,
        title=vulnerability.title,
        description=vulnerability.description,
        severity=vulnerability.severity,
        cvss_score=vulnerability.cvss_score,
        cvss_vector=vulnerability.cvss_vector,
        cve_id=vulnerability.cve_id,
        cwe_id=vulnerability.cwe_id,
        port=vulnerability.port,
        service=vulnerability.service,
        protocol=vulnerability.protocol,
        url=vulnerability.url,
        evidence=vulnerability.evidence,
        solution=vulnerability.solution,
        references=vulnerability.references,
        owasp_category=vulnerability.owasp_category,
        compliance_frameworks=vulnerability.compliance_frameworks,
        discovered_at=vulnerability.discovered_at.isoformat() if vulnerability.discovered_at else "",
        verified_at=vulnerability.verified_at.isoformat() if vulnerability.verified_at else None,
        status=vulnerability.status,
        verified=vulnerability.verified
    )

@router.patch("/{vulnerability_id}", response_model=VulnerabilityResponse)
async def update_vulnerability(
    vulnerability_id: int,
    update_data: VulnerabilityUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Update vulnerability status"""
    
    vulnerability = db.query(Vulnerability).join(Scan).filter(
        Vulnerability.id == vulnerability_id,
        Scan.user_id == current_user.id
    ).first()
    
    if not vulnerability:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found"
        )
    
    # Update fields
    if update_data.status is not None:
        vulnerability.status = update_data.status
    
    if update_data.verified is not None:
        vulnerability.verified = update_data.verified
        if update_data.verified:
            vulnerability.verified_at = datetime.utcnow()
    
    db.commit()
    db.refresh(vulnerability)
    
    return vulnerability

@router.get("/stats/summary")
async def get_vulnerability_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get vulnerability statistics summary"""
    
    # Get user's scans
    user_scans = db.query(Scan).filter(Scan.user_id == current_user.id).all()
    scan_ids = [scan.id for scan in user_scans]
    
    if not scan_ids:
        return {
            "total_vulnerabilities": 0,
            "by_severity": {},
            "by_status": {},
            "by_scan_type": {},
            "top_cves": [],
            "risk_trend": []
        }
    
    # Total vulnerabilities
    total_vulns = db.query(Vulnerability).filter(Vulnerability.scan_id.in_(scan_ids)).count()
    
    # By severity
    severity_stats = db.query(Vulnerability.severity, db.func.count(Vulnerability.id)).filter(
        Vulnerability.scan_id.in_(scan_ids)
    ).group_by(Vulnerability.severity).all()
    
    # By status
    status_stats = db.query(Vulnerability.status, db.func.count(Vulnerability.id)).filter(
        Vulnerability.scan_id.in_(scan_ids)
    ).group_by(Vulnerability.status).all()
    
    # By scan type
    scan_type_stats = db.query(Scan.scan_type, db.func.count(Vulnerability.id)).join(
        Vulnerability, Scan.id == Vulnerability.scan_id
    ).filter(Scan.user_id == current_user.id).group_by(Scan.scan_type).all()
    
    # Top CVEs
    top_cves = db.query(Vulnerability.cve_id, db.func.count(Vulnerability.id)).filter(
        Vulnerability.scan_id.in_(scan_ids),
        Vulnerability.cve_id.isnot(None)
    ).group_by(Vulnerability.cve_id).order_by(db.func.count(Vulnerability.id).desc()).limit(10).all()
    
    return {
        "total_vulnerabilities": total_vulns,
        "by_severity": dict(severity_stats),
        "by_status": dict(status_stats),
        "by_scan_type": dict(scan_type_stats),
        "top_cves": [{"cve_id": cve[0], "count": cve[1]} for cve in top_cves],
        "risk_trend": []  # TODO: Implement risk trend calculation
    }
