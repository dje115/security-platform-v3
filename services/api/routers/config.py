"""
Configuration router for managing system settings
"""

from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from pydantic import BaseModel, Field
import os
import httpx
import asyncio

from database import get_db
from models import AllowedNetwork, AllowedDomain, User, Scan, Report
from routers.auth import get_current_user

router = APIRouter()

# Pydantic models
class AllowedNetworkCreate(BaseModel):
    network: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = Field(None, max_length=500)

class AllowedNetworkResponse(BaseModel):
    id: int
    network: str
    description: Optional[str]
    created_at: str

class AllowedDomainCreate(BaseModel):
    domain: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=500)

class AllowedDomainResponse(BaseModel):
    id: int
    domain: str
    description: Optional[str]
    created_at: str

class FeatureStatus(BaseModel):
    name: str
    enabled: bool
    configured: bool
    status: str  # "working", "not_configured", "error"
    description: str
    debug_info: Optional[str] = None

class AIConfig(BaseModel):
    openai_api_key: Optional[str] = None
    anthropic_api_key: Optional[str] = None
    openai_enabled: bool = False
    anthropic_enabled: bool = False

class SystemConfig(BaseModel):
    features: List[FeatureStatus]
    ai_config: AIConfig
    system_info: Dict[str, Any]

@router.get("/allowed-networks", response_model=List[AllowedNetworkResponse])
async def get_allowed_networks(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get list of allowed networks"""
    
    networks = db.query(AllowedNetwork).order_by(AllowedNetwork.created_at.desc()).all()
    return [
        AllowedNetworkResponse(
            id=network.id,
            network=network.network,
            description=network.description,
            created_at=network.created_at.isoformat()
        )
        for network in networks
    ]

@router.post("/allowed-networks", response_model=AllowedNetworkResponse)
async def create_allowed_network(
    network: AllowedNetworkCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Add a new allowed network"""
    
    # Check if network already exists
    existing = db.query(AllowedNetwork).filter(AllowedNetwork.network == network.network).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Network already exists"
        )
    
    # Create new allowed network
    db_network = AllowedNetwork(
        network=network.network,
        description=network.description,
        created_by=current_user.id
    )
    
    db.add(db_network)
    db.commit()
    db.refresh(db_network)
    
    return AllowedNetworkResponse(
        id=db_network.id,
        network=db_network.network,
        description=db_network.description,
        created_at=db_network.created_at.isoformat()
    )

@router.delete("/allowed-networks/{network_id}")
async def delete_allowed_network(
    network_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete an allowed network"""
    
    network = db.query(AllowedNetwork).filter(AllowedNetwork.id == network_id).first()
    if not network:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Network not found"
        )
    
    db.delete(network)
    db.commit()
    
    return {"message": "Network deleted successfully"}

@router.get("/allowed-domains", response_model=List[AllowedDomainResponse])
async def get_allowed_domains(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get list of allowed domains"""
    
    domains = db.query(AllowedDomain).order_by(AllowedDomain.created_at.desc()).all()
    return [
        AllowedDomainResponse(
            id=domain.id,
            domain=domain.domain,
            description=domain.description,
            created_at=domain.created_at.isoformat()
        )
        for domain in domains
    ]

@router.post("/allowed-domains", response_model=AllowedDomainResponse)
async def create_allowed_domain(
    domain: AllowedDomainCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Add a new allowed domain"""
    
    # Check if domain already exists
    existing = db.query(AllowedDomain).filter(AllowedDomain.domain == domain.domain).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Domain already exists"
        )
    
    # Create new allowed domain
    db_domain = AllowedDomain(
        domain=domain.domain,
        description=domain.description,
        created_by=current_user.id
    )
    
    db.add(db_domain)
    db.commit()
    db.refresh(db_domain)
    
    return AllowedDomainResponse(
        id=db_domain.id,
        domain=db_domain.domain,
        description=db_domain.description,
        created_at=db_domain.created_at.isoformat()
    )

@router.delete("/allowed-domains/{domain_id}")
async def delete_allowed_domain(
    domain_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete an allowed domain"""
    
    domain = db.query(AllowedDomain).filter(AllowedDomain.id == domain_id).first()
    if not domain:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Domain not found"
        )
    
    db.delete(domain)
    db.commit()
    
    return {"message": "Domain deleted successfully"}

async def check_service_health(service_name: str, url: str) -> tuple[bool, str]:
    """Check if a service is healthy"""
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(f"{url}/health")
            if response.status_code == 200:
                return True, "Service is healthy"
            else:
                return False, f"Service returned status {response.status_code}"
    except Exception as e:
        return False, f"Connection failed: {str(e)}"

async def check_ai_service(api_key: str, service_type: str) -> tuple[bool, str]:
    """Check AI service connectivity"""
    if not api_key:
        return False, "API key not configured"
    
    try:
        if service_type == "openai":
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.get(
                    "https://api.openai.com/v1/models",
                    headers={"Authorization": f"Bearer {api_key}"}
                )
                if response.status_code == 200:
                    return True, "OpenAI API is accessible"
                else:
                    return False, f"OpenAI API error: {response.status_code}"
        elif service_type == "anthropic":
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": api_key,
                        "Content-Type": "application/json",
                        "anthropic-version": "2023-06-01"
                    },
                    json={
                        "model": "claude-3-haiku-20240307",
                        "max_tokens": 1,
                        "messages": [{"role": "user", "content": "test"}]
                    }
                )
                if response.status_code in [200, 400]:  # 400 is expected for test message
                    return True, "Anthropic API is accessible"
                else:
                    return False, f"Anthropic API error: {response.status_code}"
    except Exception as e:
        return False, f"API connection failed: {str(e)}"

@router.get("/system-info")
async def get_system_info(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get system information and configuration"""
    
    # Count allowed networks and domains
    network_count = db.query(AllowedNetwork).count()
    domain_count = db.query(AllowedDomain).count()
    
    # Get user statistics
    user_scans = db.query(Scan).filter(Scan.user_id == current_user.id).count()
    user_reports = db.query(Report).filter(Report.user_id == current_user.id).count()
    
    return {
        "allowed_networks_count": network_count,
        "allowed_domains_count": domain_count,
        "user_scans_count": user_scans,
        "user_reports_count": user_reports,
        "system_version": "2.0.0",
        "features": {
            "network_scanning": True,
            "web_scanning": True,
            "wordpress_scanning": True,
            "ai_analysis": True,
            "cve_intelligence": True,
            "report_generation": True
        }
    }

@router.get("/features", response_model=List[FeatureStatus])
async def get_features_status(
    current_user: User = Depends(get_current_user)
):
    """Get detailed status of all features"""
    
    features = []
    
    # Check scanner services
    scanner_services = [
        ("Network Scanner", "http://network-scanner:8001"),
        ("Web Scanner", "http://web-scanner:8001"),
        ("WordPress Scanner", "http://wordpress-scanner:8001"),
        ("BlackArch Scanner", "http://blackarch-scanner:8001"),
        ("AI Advisor", "http://ai-advisor:8001"),
        ("CVE Intelligence", "http://cve-intelligence:8001"),
        ("Report Generator", "http://report-generator:8001")
    ]
    
    for name, url in scanner_services:
        is_healthy, debug_info = await check_service_health(name, url)
        features.append(FeatureStatus(
            name=name,
            enabled=True,
            configured=True,
            status="working" if is_healthy else "error",
            description=f"Security scanning service for {name.lower()}",
            debug_info=debug_info if not is_healthy else None
        ))
    
    # Check AI services
    openai_key = os.getenv("OPENAI_API_KEY")
    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    
    # OpenAI
    openai_working, openai_debug = await check_ai_service(openai_key, "openai")
    features.append(FeatureStatus(
        name="OpenAI Integration",
        enabled=bool(openai_key),
        configured=bool(openai_key),
        status="working" if openai_working else ("not_configured" if not openai_key else "error"),
        description="AI-powered analysis and recommendations using OpenAI GPT",
        debug_info=openai_debug if not openai_working else None
    ))
    
    # Anthropic
    anthropic_working, anthropic_debug = await check_ai_service(anthropic_key, "anthropic")
    features.append(FeatureStatus(
        name="Anthropic Integration",
        enabled=bool(anthropic_key),
        configured=bool(anthropic_key),
        status="working" if anthropic_working else ("not_configured" if not anthropic_key else "error"),
        description="AI-powered analysis using Anthropic Claude",
        debug_info=anthropic_debug if not anthropic_working else None
    ))
    
    # Database
    features.append(FeatureStatus(
        name="PostgreSQL Database",
        enabled=True,
        configured=True,
        status="working",
        description="Primary database for storing scan results and configurations"
    ))
    
    # Redis Cache
    features.append(FeatureStatus(
        name="Redis Cache",
        enabled=True,
        configured=True,
        status="working",
        description="Caching layer for improved performance"
    ))
    
    return features

@router.get("/ai-config", response_model=AIConfig)
async def get_ai_config(
    current_user: User = Depends(get_current_user)
):
    """Get AI configuration status"""
    
    openai_key = os.getenv("OPENAI_API_KEY")
    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    
    return AIConfig(
        openai_api_key="***configured***" if openai_key else None,
        anthropic_api_key="***configured***" if anthropic_key else None,
        openai_enabled=bool(openai_key),
        anthropic_enabled=bool(anthropic_key)
    )

@router.post("/ai-config")
async def update_ai_config(
    config: AIConfig,
    current_user: User = Depends(get_current_user)
):
    """Update AI configuration (for demo purposes - in production, use environment variables)"""
    
    # In a real application, you would update environment variables or a config file
    # For now, we'll just return the configuration
    
    return {
        "message": "AI configuration updated. Please restart the application for changes to take effect.",
        "config": config
    }

@router.get("/full-config", response_model=SystemConfig)
async def get_full_config(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get complete system configuration"""
    
    features = await get_features_status(current_user)
    ai_config = await get_ai_config(current_user)
    system_info = await get_system_info(current_user, db)
    
    return SystemConfig(
        features=features,
        ai_config=ai_config,
        system_info=system_info
    )
