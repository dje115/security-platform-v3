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
from docx import Document
from docx.shared import Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.shared import OxmlElement, qn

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

# Add custom filters
def strftime_filter(date_str, format_str):
    """Format date string"""
    try:
        if isinstance(date_str, str):
            from datetime import datetime
            dt = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
            return dt.strftime(format_str)
        return date_str
    except:
        return date_str

env.filters['strftime'] = strftime_filter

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
        
        # Get AI analysis for executive reports
        ai_analysis = None
        if request.include_ai_analysis and request.report_type in ["executive", "combined"]:
            scan_id = scan_data.get("id")
            if scan_id:
                ai_analysis = await self._get_ai_analysis(scan_id)
        
        # Extract scan data from service response
        if "scan" in scan_data:
            scan_info = scan_data["scan"]
        else:
            scan_info = scan_data
        
        # Prepare report data
        report_data = {
            "scan": scan_info,
            "report_type": request.report_type,
            "generated_at": datetime.now().isoformat(),
            "custom_notes": request.custom_notes,
            "include_ai_analysis": request.include_ai_analysis,
            "ai_analysis": ai_analysis
        }
        
        # Choose template based on report type
        if request.report_type == "technical":
            template = env.get_template("technical_report.html")
        elif request.report_type == "executive":
            template = env.get_template("executive_report.html")
        else:  # combined
            template = env.get_template("combined_report.html")
        
        return template.render(**report_data)
    
    async def _get_ai_analysis(self, scan_id: int) -> Optional[Dict]:
        """Get AI analysis for the scan"""
        try:
            # Use the same service token as the scan data fetch
            service_token = os.getenv("SERVICE_TOKEN", "service-token-123")
            headers = {"X-Service-Token": service_token}
            
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f"{self.api_url}/api/scans/{scan_id}/ai-analysis/service",
                    headers=headers
                )
                if response.status_code == 200:
                    return response.json()
                else:
                    logger.warning(f"AI analysis not available: {response.status_code} - {response.text}")
                    return None
        except Exception as e:
            logger.warning(f"Failed to get AI analysis: {e}")
            return None
    
    async def _save_report(self, content: str, request: ReportRequest) -> Path:
        """Save report to file"""
        if request.format == "html":
            file_path = REPORTS_DIR / f"{request.report_id}.html"
            file_path.write_text(content)
        elif request.format == "docx":
            # Generate Word document
            file_path = REPORTS_DIR / f"{request.report_id}.docx"
            # Get scan data for Word generation
            scan_data = await self._fetch_scan_data(request.scan_id)
            if scan_data and "scan" in scan_data:
                scan_info = scan_data["scan"]
            else:
                scan_info = scan_data or {}
            await self._generate_word_document(content, request, scan_info, file_path)
        else:
            # Default to HTML
            file_path = REPORTS_DIR / f"{request.report_id}.html"
            file_path.write_text(content)
        
        return file_path
    
    async def _generate_word_document(self, html_content: str, request: ReportRequest, scan_data: Dict, file_path: Path):
        """Generate Word document from report data"""
        try:
            doc = Document()
            
            # Add title
            title = doc.add_heading('Executive Security Assessment', 0)
            title.alignment = WD_ALIGN_PARAGRAPH.CENTER
            
            # Add subtitle
            subtitle = doc.add_heading('Comprehensive Security Posture Review', level=1)
            subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
            
            # Add metadata
            doc.add_heading('Report Information', level=2)
            p = doc.add_paragraph()
            p.add_run('Assessment Target: ').bold = True
            p.add_run(f"{scan_data.get('target', 'N/A')}")
            
            p = doc.add_paragraph()
            p.add_run('Assessment Type: ').bold = True
            p.add_run(f"{scan_data.get('scan_type', 'N/A').title()} Security Scan")
            
            p = doc.add_paragraph()
            p.add_run('Assessment Date: ').bold = True
            p.add_run(f"{scan_data.get('created_at', 'N/A')}")
            
            p = doc.add_paragraph()
            p.add_run('Report Generated: ').bold = True
            p.add_run(f"{datetime.now().strftime('%B %d, %Y at %I:%M %p')}")
            
            # Add executive summary
            doc.add_heading('Executive Summary', level=2)
            summary_text = f"""
This security assessment provides a comprehensive evaluation of the security posture for {scan_data.get('target', 'the target system')}. 
The assessment was conducted using advanced security scanning techniques to identify potential vulnerabilities and security risks.

The assessment discovered {scan_data.get('devices_found', 0)} active devices and identified {scan_data.get('vulnerabilities_found', 0)} potential security vulnerabilities. 
Based on our analysis, the overall security risk level is: {scan_data.get('risk_score', 0)}/10.

This report provides strategic recommendations to address identified risks and improve the overall security posture of your organization.
            """
            doc.add_paragraph(summary_text.strip())
            
            # Add key findings
            doc.add_heading('Key Security Findings', level=2)
            
            doc.add_heading('Network Discovery', level=3)
            doc.add_paragraph(f"The assessment identified {scan_data.get('devices_found', 0)} active devices on the target network.")
            
            doc.add_heading('Vulnerability Assessment', level=3)
            doc.add_paragraph(f"{scan_data.get('vulnerabilities_found', 0)} potential security vulnerabilities were identified during the assessment.")
            
            doc.add_heading('Risk Assessment', level=3)
            doc.add_paragraph(f"The overall risk score of {scan_data.get('risk_score', 0)}/10 indicates a moderate risk level.")
            
            # Add recommendations
            doc.add_heading('Strategic Recommendations', level=2)
            
            doc.add_heading('Immediate Actions (0-30 days)', level=3)
            recommendations = [
                "Review and validate current security controls and monitoring systems",
                "Implement regular security assessment schedule for ongoing monitoring",
                "Establish clear communication channels for security incident reporting"
            ]
            for rec in recommendations:
                doc.add_paragraph(rec, style='List Bullet')
            
            doc.add_heading('Short-term Initiatives (1-3 months)', level=3)
            short_term = [
                "Develop comprehensive vulnerability management program with defined SLAs",
                "Implement security awareness training for all staff members",
                "Establish regular security assessment and penetration testing schedule",
                "Review and update security policies and procedures"
            ]
            for rec in short_term:
                doc.add_paragraph(rec, style='List Bullet')
            
            doc.add_heading('Long-term Strategic Goals (3-12 months)', level=3)
            long_term = [
                "Implement comprehensive security governance framework",
                "Establish continuous security monitoring and threat intelligence capabilities",
                "Develop business continuity and disaster recovery plans",
                "Create security metrics and reporting dashboard for executive oversight"
            ]
            for rec in long_term:
                doc.add_paragraph(rec, style='List Bullet')
            
            # Add custom notes if provided
            if request.custom_notes:
                doc.add_heading('Additional Notes', level=2)
                doc.add_paragraph(request.custom_notes)
            
            # Save document
            doc.save(str(file_path))
            
        except Exception as e:
            logger.error(f"Failed to generate Word document: {e}")
            # Fallback to HTML if Word generation fails
            html_path = file_path.with_suffix('.html')
            html_path.write_text(html_content)
            raise e
    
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
        # Try to find the file with different extensions
        possible_extensions = ['.html', '.docx', '.pdf']
        file_path = None
        file_extension = None
        
        for ext in possible_extensions:
            test_path = REPORTS_DIR / f"{report_id}{ext}"
            if test_path.exists():
                file_path = test_path
                file_extension = ext
                break
        
        if not file_path:
            logger.error(f"Report file not found for {report_id}")
            raise HTTPException(status_code=404, detail="Report file not found")
        
        logger.info(f"Found report file: {file_path}")
        
        # Handle different file types
        if file_extension == '.html':
            content = file_path.read_text()
            logger.info(f"Found HTML report file, size: {len(content)} characters")
            return content
        elif file_extension in ['.docx', '.pdf']:
            # For binary files, return the raw bytes
            content = file_path.read_bytes()
            logger.info(f"Found {file_extension} report file, size: {len(content)} bytes")
            from fastapi.responses import Response
            content_type_map = {
                '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                '.pdf': 'application/pdf'
            }
            return Response(
                content=content,
                media_type=content_type_map.get(file_extension, 'application/octet-stream')
            )
        else:
            # Fallback to text
            content = file_path.read_text()
            return content
            
    except Exception as e:
        logger.error(f"Error reading report file: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/generate")
async def generate_report(request: ReportRequest):
    """Generate a security report"""
    try:
        generator = ReportGenerator()
        result = await generator.generate_report(request)
        return result
    except Exception as e:
        logger.error(f"Report generation failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
