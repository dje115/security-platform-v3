"""
Security Platform API
Main FastAPI application for security scanning and management
"""

import os
import logging
from contextlib import asynccontextmanager
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from models import Base, User, Scan, Vulnerability, Report
from routers import auth, vulnerabilities, reports, dashboard, config
from routers import scans
from database import get_db
from config import settings

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Security
security = HTTPBearer()

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan management"""
    # Startup
    logger.info("Starting Security Platform API...")
    
    # Create database tables
    engine = create_engine(settings.DATABASE_URL)
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables created")
    
    yield
    
    # Shutdown
    logger.info("Shutting down Security Platform API...")

# Create FastAPI app
app = FastAPI(
    title="Security Platform API",
    description="Comprehensive security scanning and management platform",
    version="2.0.0",
    lifespan=lifespan
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://security-frontend:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(auth.router, prefix="/api/auth", tags=["Authentication"])
app.include_router(scans.router, prefix="/api/scans", tags=["Scans"])
app.include_router(vulnerabilities.router, prefix="/api/vulnerabilities", tags=["Vulnerabilities"])
app.include_router(reports.router, prefix="/api/reports", tags=["Reports"])
app.include_router(dashboard.router, prefix="/api/dashboard", tags=["Dashboard"])
app.include_router(config.router, prefix="/api/config", tags=["Configuration"])

@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "message": "Security Platform API",
        "version": "2.0.0",
        "status": "running"
    }

@app.get("/debug/scans")
async def debug_scans():
    """Debug endpoint to check scan status - no auth required"""
    from database import SessionLocal
    from models import Scan
    from sqlalchemy import desc
    
    db = SessionLocal()
    try:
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
    finally:
        db.close()

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "security-api"}

@app.get("/api/status")
async def get_status():
    """Get system status"""
    return {
        "api": "running",
        "database": "connected",
        "redis": "connected",
        "services": {
            "network_scanner": "available",
            "web_scanner": "available", 
            "wordpress_scanner": "available",
            "ai_advisor": "available",
            "cve_intelligence": "available",
            "report_generator": "available"
        }
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
