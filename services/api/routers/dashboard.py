"""
Dashboard router for analytics and overview data
"""

from typing import Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from datetime import datetime, timedelta
from pydantic import BaseModel

from database import get_db
from models import Scan, Vulnerability, Report, User
from routers.auth import get_current_user

router = APIRouter()

# Pydantic models
class DashboardStats(BaseModel):
    total_scans: int
    active_scans: int
    completed_scans: int
    total_vulnerabilities: int
    critical_vulnerabilities: int
    high_vulnerabilities: int
    medium_vulnerabilities: int
    low_vulnerabilities: int
    total_reports: int
    avg_risk_score: float

class ScanTrend(BaseModel):
    date: str
    scans: int
    vulnerabilities: int

class TopVulnerability(BaseModel):
    title: str
    severity: str
    count: int
    cve_id: Optional[str]

class RecentActivity(BaseModel):
    type: str  # scan, vulnerability, report
    title: str
    timestamp: datetime
    status: str

@router.get("/stats", response_model=DashboardStats)
async def get_dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get dashboard statistics"""
    
    # Scan statistics
    total_scans = db.query(Scan).filter(Scan.user_id == current_user.id).count()
    active_scans = db.query(Scan).filter(
        Scan.user_id == current_user.id,
        Scan.status.in_(["pending", "running"])
    ).count()
    completed_scans = db.query(Scan).filter(
        Scan.user_id == current_user.id,
        Scan.status == "completed"
    ).count()
    
    # Vulnerability statistics - parse actual scan results
    user_scans = db.query(Scan).filter(Scan.user_id == current_user.id).all()
    
    # Parse scan results to get accurate vulnerability counts
    total_vulnerabilities = 0
    critical_vulnerabilities = 0
    high_vulnerabilities = 0
    medium_vulnerabilities = 0
    low_vulnerabilities = 0
    
    for scan in user_scans:
        if scan.status == "completed":
            # Parse scan results from file
            scan_results = _parse_scan_results_for_dashboard(scan)
            total_vulnerabilities += scan_results["total_vulnerabilities"]
            critical_vulnerabilities += scan_results["critical_count"]
            high_vulnerabilities += scan_results["high_count"]
            medium_vulnerabilities += scan_results["medium_count"]
            low_vulnerabilities += scan_results["low_count"]
    
    # Report statistics
    total_reports = db.query(Report).filter(Report.user_id == current_user.id).count()
    
    # Average risk score
    avg_risk_score = db.query(func.avg(Scan.risk_score)).filter(
        Scan.user_id == current_user.id,
        Scan.status == "completed"
    ).scalar() or 0.0
    
    return DashboardStats(
        total_scans=total_scans,
        active_scans=active_scans,
        completed_scans=completed_scans,
        total_vulnerabilities=total_vulnerabilities,
        critical_vulnerabilities=critical_vulnerabilities,
        high_vulnerabilities=high_vulnerabilities,
        medium_vulnerabilities=medium_vulnerabilities,
        low_vulnerabilities=low_vulnerabilities,
        total_reports=total_reports,
        avg_risk_score=round(avg_risk_score, 2)
    )

@router.get("/trends")
async def get_scan_trends(
    days: int = 30,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get scan trends over time"""
    
    start_date = datetime.utcnow() - timedelta(days=days)
    
    # Get scan trends
    scan_trends = db.query(
        func.date(Scan.created_at).label('date'),
        func.count(Scan.id).label('scans')
    ).filter(
        Scan.user_id == current_user.id,
        Scan.created_at >= start_date
    ).group_by(func.date(Scan.created_at)).order_by('date').all()
    
    # Get vulnerability trends
    user_scan_ids = db.query(Scan.id).filter(Scan.user_id == current_user.id).subquery()
    
    vuln_trends = db.query(
        func.date(Vulnerability.discovered_at).label('date'),
        func.count(Vulnerability.id).label('vulnerabilities')
    ).filter(
        Vulnerability.scan_id.in_(user_scan_ids),
        Vulnerability.discovered_at >= start_date
    ).group_by(func.date(Vulnerability.discovered_at)).order_by('date').all()
    
    # Combine trends
    trend_dict = {}
    for trend in scan_trends:
        trend_dict[trend.date.isoformat()] = {
            'date': trend.date.isoformat(),
            'scans': trend.scans,
            'vulnerabilities': 0
        }
    
    for trend in vuln_trends:
        date_str = trend.date.isoformat()
        if date_str in trend_dict:
            trend_dict[date_str]['vulnerabilities'] = trend.vulnerabilities
        else:
            trend_dict[date_str] = {
                'date': date_str,
                'scans': 0,
                'vulnerabilities': trend.vulnerabilities
            }
    
    return list(trend_dict.values())

@router.get("/top-vulnerabilities")
async def get_top_vulnerabilities(
    limit: int = 10,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get top vulnerabilities by count"""
    
    # Get user's completed scans with vulnerabilities
    user_scans = db.query(Scan).filter(
        Scan.user_id == current_user.id,
        Scan.status == "completed",
        Scan.vulnerabilities_found > 0
    ).order_by(desc(Scan.created_at)).limit(50).all()
    
    # Aggregate vulnerabilities from scan results
    vulnerability_counts = {}
    
    for scan in user_scans:
        # Determine severity based on risk score
        if (scan.risk_score or 0) >= 8:
            severity = "Critical"
        elif (scan.risk_score or 0) >= 6:
            severity = "High"
        elif (scan.risk_score or 0) >= 4:
            severity = "Medium"
        else:
            severity = "Low"
        
        # Create vulnerability entries based on scan type and findings
        if scan.scan_type == "network":
            vuln_title = f"Open Ports Detected ({scan.target})"
        elif scan.scan_type == "blackarch":
            vuln_title = f"Security Assessment Findings ({scan.target})"
        elif scan.scan_type == "web":
            vuln_title = f"Web Application Issues ({scan.target})"
        else:
            vuln_title = f"{scan.scan_type.title()} Scan Findings ({scan.target})"
        
        key = (vuln_title, severity)
        if key not in vulnerability_counts:
            vulnerability_counts[key] = 0
        vulnerability_counts[key] += scan.vulnerabilities_found or 1
    
    # Convert to list and sort by count
    top_vulns = []
    for (title, severity), count in vulnerability_counts.items():
        top_vulns.append(TopVulnerability(
            title=title,
            severity=severity,
            count=count,
            cve_id=None
        ))
    
    # Sort by count and limit
    top_vulns.sort(key=lambda x: x.count, reverse=True)
    return top_vulns[:limit]

@router.get("/recent-activity")
async def get_recent_activity(
    limit: int = 20,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get recent activity"""
    
    activities = []
    
    # Recent scans
    recent_scans = db.query(Scan).filter(
        Scan.user_id == current_user.id
    ).order_by(desc(Scan.created_at)).limit(limit).all()
    
    for scan in recent_scans:
        activities.append(RecentActivity(
            type="scan",
            title=f"Scan: {scan.name}",
            timestamp=scan.created_at,
            status=scan.status
        ))
    
    # Recent reports
    recent_reports = db.query(Report).filter(
        Report.user_id == current_user.id
    ).order_by(desc(Report.created_at)).limit(limit).all()
    
    for report in recent_reports:
        activities.append(RecentActivity(
            type="report",
            title=f"Report: {report.title}",
            timestamp=report.created_at,
            status=report.status
        ))
    
    # Sort by timestamp and limit
    activities.sort(key=lambda x: x.timestamp, reverse=True)
    return activities[:limit]

@router.get("/risk-distribution")
async def get_risk_distribution(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get risk score distribution"""
    
    # Get all completed scans with risk scores
    completed_scans = db.query(Scan.risk_score).filter(
        Scan.user_id == current_user.id,
        Scan.status == "completed",
        Scan.risk_score.isnot(None)
    ).all()
    
    # Group by rounded risk scores in Python
    risk_groups = {}
    for scan in completed_scans:
        rounded_score = round(float(scan.risk_score), 1)
        risk_groups[rounded_score] = risk_groups.get(rounded_score, 0) + 1
    
    risk_distribution = [
        {"risk_score": score, "count": count}
        for score, count in sorted(risk_groups.items())
    ]
    
    return risk_distribution

@router.get("/feature-status")
async def get_feature_status(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get status of various platform features"""
    
    features = {
        "ai_advisor": {
            "name": "AI Advisor",
            "status": "enabled",
            "description": "AI-powered security recommendations",
            "icon": "brain"
        },
        "cve_intelligence": {
            "name": "CVE Intelligence",
            "status": "enabled", 
            "description": "CVE data and vulnerability intelligence",
            "icon": "shield"
        },
        "report_generator": {
            "name": "Report Generator",
            "status": "enabled",
            "description": "Professional security reports",
            "icon": "file-text"
        },
        "network_scanner": {
            "name": "Network Scanner",
            "status": "enabled",
            "description": "Network discovery and port scanning",
            "icon": "network"
        },
        "web_scanner": {
            "name": "Web Scanner",
            "status": "enabled",
            "description": "Web application security scanning",
            "icon": "globe"
        },
        "blackarch_scanner": {
            "name": "BlackArch Scanner",
            "status": "enabled",
            "description": "Advanced penetration testing tools",
            "icon": "zap"
        },
        "wordpress_scanner": {
            "name": "WordPress Scanner",
            "status": "enabled",
            "description": "WordPress-specific security scanning",
            "icon": "wordpress"
        }
    }
    
    # Check actual service health
    try:
        import httpx
        
        # Check AI Advisor
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get("http://ai-advisor:8001/health", timeout=2.0)
                if response.status_code == 200:
                    data = response.json()
                    features["ai_advisor"]["status"] = "enabled" if data.get("ai_available") else "disabled"
                else:
                    features["ai_advisor"]["status"] = "error"
        except:
            features["ai_advisor"]["status"] = "error"
        
        # Check CVE Intelligence
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get("http://cve-intelligence:8001/health", timeout=2.0)
                features["cve_intelligence"]["status"] = "enabled" if response.status_code == 200 else "error"
        except:
            features["cve_intelligence"]["status"] = "error"
        
        # Check Report Generator
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get("http://report-generator:8001/health", timeout=2.0)
                features["report_generator"]["status"] = "enabled" if response.status_code == 200 else "error"
        except:
            features["report_generator"]["status"] = "error"
            
    except Exception as e:
        # If health checks fail, mark as unknown
        for feature in features.values():
            if feature["status"] == "enabled":
                feature["status"] = "unknown"
    
    return {
        "features": list(features.values()),
        "last_checked": datetime.utcnow().isoformat()
    }

def _parse_scan_results_for_dashboard(scan):
    """Parse scan results to extract vulnerability counts by severity"""
    import os
    import json
    
    result = {
        "total_vulnerabilities": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0
    }
    
    try:
        scan_file_path = f"/app/data/scans/scan_{scan.scan_id}.json"
        if os.path.exists(scan_file_path):
            with open(scan_file_path, 'r') as f:
                scan_data = json.load(f)
            
            # Parse based on scan type
            if scan.scan_type == "network" and "network_scan" in scan_data:
                network_scan = scan_data["network_scan"]
                
                # Count open ports as potential vulnerabilities
                if "masscan_scan" in network_scan and network_scan["masscan_scan"].get("success"):
                    stdout = network_scan["masscan_scan"].get("stdout", "")
                    open_ports = []
                    for line in stdout.split('\n'):
                        if "Discovered open port" in line:
                            parts = line.split()
                            if len(parts) >= 4:
                                port_info = parts[3].split('/')
                                if len(port_info) == 2:
                                    port = int(port_info[0])
                                    open_ports.append(port)
                    
                    # Classify ports by risk level
                    high_risk_ports = [22, 23, 21, 3389, 5432, 3306, 6379, 27017]  # SSH, Telnet, FTP, RDP, DBs
                    medium_risk_ports = [80, 443, 8080, 8443]  # HTTP variants
                    
                    for port in open_ports:
                        if port in high_risk_ports:
                            result["high_count"] += 1
                        elif port in medium_risk_ports:
                            result["medium_count"] += 1
                        else:
                            result["low_count"] += 1
                    
                    result["total_vulnerabilities"] = len(open_ports)
            
            elif scan.scan_type == "web" and "web_scan" in scan_data:
                web_scan = scan_data["web_scan"]
                
                # Count web vulnerabilities
                for tool, result_data in web_scan.items():
                    if result_data.get("success") and result_data.get("stdout"):
                        # Simple parsing - count lines with vulnerability indicators
                        stdout = result_data["stdout"]
                        vuln_indicators = ["vulnerability", "issue", "problem", "warning", "error"]
                        vuln_count = sum(1 for line in stdout.split('\n') 
                                       if any(indicator in line.lower() for indicator in vuln_indicators))
                        
                        if tool == "nikto_scan":
                            result["high_count"] += min(vuln_count, 5)  # Cap high severity
                        elif tool in ["sqlmap_scan", "dirb_scan"]:
                            result["medium_count"] += min(vuln_count, 3)  # Cap medium severity
                        else:
                            result["low_count"] += min(vuln_count, 2)  # Cap low severity
                
                result["total_vulnerabilities"] = result["critical_count"] + result["high_count"] + result["medium_count"] + result["low_count"]
            
            elif scan.scan_type == "blackarch":
                # For BlackArch scans, use risk score to estimate
                risk_score = scan.risk_score or 0
                if risk_score >= 8:
                    result["critical_count"] = 1
                elif risk_score >= 6:
                    result["high_count"] = 1
                elif risk_score >= 4:
                    result["medium_count"] = 1
                else:
                    result["low_count"] = 1
                result["total_vulnerabilities"] = 1
    
    except Exception as e:
        # Fallback to basic estimation
        risk_score = scan.risk_score or 0
        if risk_score >= 8:
            result["critical_count"] = 1
        elif risk_score >= 6:
            result["high_count"] = 1
        elif risk_score >= 4:
            result["medium_count"] = 1
        else:
            result["low_count"] = 1
        result["total_vulnerabilities"] = 1
    
    return result
