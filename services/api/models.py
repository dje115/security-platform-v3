"""
Database models for the Security Platform
"""

from sqlalchemy import Column, Integer, String, DateTime, Text, Float, Boolean, ForeignKey, JSON
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
from datetime import datetime
from database import Base

class User(Base):
    """User model for authentication"""
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(100), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True)
    is_admin = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_login = Column(DateTime)
    
    # Relationships
    scans = relationship("Scan", back_populates="user")

class Scan(Base):
    """Scan model for tracking security scans"""
    __tablename__ = "scans"
    
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(String(50), unique=True, index=True, nullable=False)
    name = Column(String(200), nullable=False)
    target = Column(String(500), nullable=False)
    scan_type = Column(String(50), nullable=False)  # network, web, wordpress
    status = Column(String(20), default="pending")  # pending, running, completed, failed
    user_id = Column(Integer, ForeignKey("users.id"))
    
    # Scan configuration
    config = Column(JSON)
    
    # Results
    devices_found = Column(Integer, default=0)
    vulnerabilities_found = Column(Integer, default=0)
    risk_score = Column(Float, default=0.0)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    started_at = Column(DateTime)
    completed_at = Column(DateTime)
    
    # Error handling
    error_message = Column(Text)
    
    # Relationships
    user = relationship("User", back_populates="scans")
    vulnerabilities = relationship("Vulnerability", back_populates="scan")
    reports = relationship("Report", back_populates="scan")

class Vulnerability(Base):
    """Vulnerability model for storing security findings"""
    __tablename__ = "vulnerabilities"
    
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"))
    vulnerability_id = Column(String(100), index=True)
    
    # Vulnerability details
    title = Column(String(500), nullable=False)
    description = Column(Text)
    severity = Column(String(20), nullable=False)  # Critical, High, Medium, Low, Info
    cvss_score = Column(Float)
    cvss_vector = Column(String(200))
    
    # CVE information
    cve_id = Column(String(20), index=True)
    cwe_id = Column(String(20))
    
    # Technical details
    port = Column(Integer)
    service = Column(String(100))
    protocol = Column(String(20))
    url = Column(String(1000))
    
    # Evidence and solution
    evidence = Column(Text)
    solution = Column(Text)
    references = Column(JSON)
    
    # OWASP and compliance
    owasp_category = Column(String(100))
    compliance_frameworks = Column(JSON)
    
    # Timestamps
    discovered_at = Column(DateTime, default=datetime.utcnow)
    verified_at = Column(DateTime)
    
    # Status
    status = Column(String(20), default="open")  # open, verified, false_positive, fixed
    verified = Column(Boolean, default=False)
    
    # Relationships
    scan = relationship("Scan", back_populates="vulnerabilities")

class Report(Base):
    """Report model for generated security reports"""
    __tablename__ = "reports"
    
    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(String(50), unique=True, index=True, nullable=False)
    scan_id = Column(Integer, ForeignKey("scans.id"))
    user_id = Column(Integer, ForeignKey("users.id"))
    
    # Report details
    title = Column(String(200), nullable=False)
    report_type = Column(String(50), nullable=False)  # technical, executive, combined
    format = Column(String(20), nullable=False)  # html, pdf
    
    # Content
    summary = Column(Text)
    executive_summary = Column(Text)
    technical_details = Column(Text)
    recommendations = Column(Text)
    
    # File information
    file_path = Column(String(500))
    file_size = Column(Integer)
    
    # AI generation
    ai_generated = Column(Boolean, default=False)
    ai_model = Column(String(100))
    ai_prompt = Column(Text)
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    generated_at = Column(DateTime)
    
    # Status
    status = Column(String(20), default="generating")  # generating, completed, failed
    
    # Relationships
    scan = relationship("Scan", back_populates="reports")

class AllowedNetwork(Base):
    """Allowed networks for scanning"""
    __tablename__ = "allowed_networks"
    
    id = Column(Integer, primary_key=True, index=True)
    network = Column(String(100), unique=True, nullable=False)
    description = Column(String(500))
    created_at = Column(DateTime, default=datetime.utcnow)
    created_by = Column(Integer, ForeignKey("users.id"))

class AllowedDomain(Base):
    """Allowed domains for web scanning"""
    __tablename__ = "allowed_domains"
    
    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String(200), unique=True, nullable=False)
    description = Column(String(500))
    created_at = Column(DateTime, default=datetime.utcnow)
    created_by = Column(Integer, ForeignKey("users.id"))
