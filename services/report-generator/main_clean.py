"""
Report Generator Service
Generates professional security reports in HTML and PDF formats
"""

import os
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import httpx
from jinja2 import Environment, FileSystemLoader
from weasyprint import HTML, CSS

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(title="Report Generator Service", version="2.0.0")

# Configuration
API_URL = os.getenv("API_URL", "http://localhost:8000")
REPORTS_DIR = Path("/app/reports")
REPORTS_DIR.mkdir(exist_ok=True)

# Jinja2 environment
env = Environment(loader=FileSystemLoader('templates'))

# Pydantic models
class ReportRequest(BaseModel):
    report_id: str
    scan_id: int
    report_type: str  # technical, executive, combined
    format: str  # html, pdf
    include_ai_analysis: bool = True
    custom_notes: Optional[str] = None

class ReportGenerator:
    """Professional report generator"""
    
    def __init__(self):
        self.api_url = API_URL
    
    async def generate_report(self, request: ReportRequest) -> Dict[str, Any]:
        """Generate a security report"""
        try:
            logger.info(f"Generating {request.report_type} report for scan {request.scan_id}")
            
            # Fetch scan data from API
            scan_data = await self._fetch_scan_data(request.scan_id)
            if not scan_data:
                raise Exception("Failed to fetch scan data")
            
            # Generate report content
            report_content = await self._generate_report_content(scan_data, request)
            
            # Save report file
            file_path = await self._save_report(report_content, request)
            
            return {
                "report_id": request.report_id,
                "file_path": str(file_path),
                "file_size": file_path.stat().st_size,
                "status": "completed",
                "generated_at": datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Report generation failed: {e}")
            return {
                "report_id": request.report_id,
                "status": "failed",
                "error": str(e),
                "generated_at": datetime.now().isoformat()
            }
    
    async def _fetch_scan_data(self, scan_id: int) -> Optional[Dict]:
        """Fetch scan data from main API"""
        try:
            service_token = os.getenv("SERVICE_TOKEN", "service-token-123")
            headers = {"X-Service-Token": service_token}
            
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f"{self.api_url}/api/scans/{scan_id}/service",
                    headers=headers
                )
                if response.status_code == 200:
                    return response.json()
                else:
                    logger.error(f"Failed to fetch scan data: {response.status_code} - {response.text}")
                    return None
        except Exception as e:
            logger.error(f"Failed to fetch scan data: {e}")
            return None
    
    async def _generate_report_content(self, scan_data: Dict, request: ReportRequest) -> str:
        """Generate report content based on type"""
        
        # Prepare report data
        report_data = {
            "scan": scan_data,
            "report_type": request.report_type,
            "generated_at": datetime.now().isoformat(),
            "custom_notes": request.custom_notes,
            "include_ai_analysis": request.include_ai_analysis
        }
        
        # Choose template based on report type
        if request.report_type == "technical":
            template = env.get_template("technical_report.html")
        elif request.report_type == "executive":
            template = env.get_template("executive_report.html")
        else:  # combined
            template = env.get_template("combined_report.html")
        
        return template.render(**report_data)
    
    async def _save_report(self, content: str, request: ReportRequest) -> Path:
        """Save report to file"""
        # Always save as HTML for now - PDF generation is problematic
        file_path = REPORTS_DIR / f"{request.report_id}.html"
        file_path.write_text(content)
        
        return file_path
    
    def _get_report_css(self) -> str:
        """Get CSS styles for reports"""
        return """
        body {
            font-family: Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 800px;
            margin: 0 auto;
            padding: 20px;
        }
        .header {
            text-align: center;
            border-bottom: 2px solid #007acc;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }
        .vulnerability {
            border: 1px solid #ddd;
            margin: 10px 0;
            padding: 15px;
            border-radius: 5px;
        }
        .critical { border-left: 5px solid #dc3545; }
        .high { border-left: 5px solid #fd7e14; }
        .medium { border-left: 5px solid #ffc107; }
        .low { border-left: 5px solid #28a745; }
        .summary {
            background-color: #f8f9fa;
            padding: 20px;
            border-radius: 5px;
            margin: 20px 0;
        }
        """

# Global generator instance
report_generator = ReportGenerator()

@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "service": "Report Generator",
        "version": "2.0.0",
        "status": "running"
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "report-generator"}

@app.get("/report/{report_id}")
async def get_report_file(report_id: str):
    """Get report file content"""
    try:
        file_path = REPORTS_DIR / f"{report_id}.html"
        logger.info(f"Looking for report file: {file_path}")
        if file_path.exists():
            content = file_path.read_text()
            logger.info(f"Found report file, size: {len(content)} characters")
            return content
        else:
            logger.error(f"Report file not found: {file_path}")
            raise HTTPException(status_code=404, detail="Report file not found")
    except Exception as e:
        logger.error(f"Error reading report file: {e}")
        raise HTTPException(status_code=500, detail=str(e))

