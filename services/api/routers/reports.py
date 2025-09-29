"""
Reports router for generating and managing security reports
"""

import uuid
import os
from datetime import datetime
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, BackgroundTasks
from sqlalchemy.orm import Session
from pydantic import BaseModel, Field
import httpx

from database import get_db
from models import Report, Scan, User
from routers.auth import get_current_user

router = APIRouter()

# Pydantic models
class ReportCreate(BaseModel):
    scan_id: int
    title: str = Field(..., min_length=1, max_length=200)
    report_type: str = Field(..., pattern="^(technical|executive|combined)$")
    format: str = Field(..., pattern="^(html|pdf|docx)$")
    include_ai_analysis: bool = True
    custom_notes: Optional[str] = None

class ReportResponse(BaseModel):
    id: int
    report_id: str
    scan_id: Optional[int]
    title: str
    report_type: str
    format: str
    summary: Optional[str]
    executive_summary: Optional[str]
    technical_details: Optional[str]
    recommendations: Optional[str]
    file_path: Optional[str]
    file_size: Optional[int]
    ai_generated: bool
    ai_model: Optional[str]
    created_at: datetime
    generated_at: Optional[datetime]
    status: str

class ReportListResponse(BaseModel):
    reports: List[ReportResponse]
    total: int
    page: int
    size: int

async def generate_report_task(report_id: str, scan_id: int, report_type: str, format: str, include_ai: bool, custom_notes: str = None):
    """Background task to generate report"""
    from database import SessionLocal
    
    db = SessionLocal()
    try:
        async with httpx.AsyncClient() as client:
            response = await client.post(
                "http://report-generator:8001/generate",
                json={
                    "report_id": report_id,
                    "scan_id": scan_id,
                    "report_type": report_type,
                    "format": format,
                    "include_ai_analysis": include_ai,
                    "custom_notes": custom_notes
                },
                timeout=300.0  # 5 minutes timeout for report generation
            )
            
            if response.status_code == 200:
                result = response.json()
                
                # Update report status in database
                report = db.query(Report).filter(Report.report_id == report_id).first()
                if report:
                    if result.get("status") == "completed":
                        report.status = "completed"
                        report.file_path = result.get("file_path")
                        report.file_size = result.get("file_size")
                        report.generated_at = datetime.utcnow()
                    else:
                        report.status = "failed"
                        report.generated_at = datetime.utcnow()
                    
                    db.commit()
            else:
                # Update report status to failed
                report = db.query(Report).filter(Report.report_id == report_id).first()
                if report:
                    report.status = "failed"
                    report.generated_at = datetime.utcnow()
                    db.commit()
                raise Exception(f"Report generator error: {response.text}")
                
    except Exception as e:
        print(f"Report generation {report_id} failed: {e}")
        # Update report status to failed
        try:
            report = db.query(Report).filter(Report.report_id == report_id).first()
            if report:
                report.status = "failed"
                report.generated_at = datetime.utcnow()
                db.commit()
        except:
            pass
    finally:
        db.close()

@router.post("/", response_model=ReportResponse)
async def create_report(
    report: ReportCreate,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Create a new security report"""
    
    # Verify scan belongs to user
    scan = db.query(Scan).filter(
        Scan.id == report.scan_id,
        Scan.user_id == current_user.id
    ).first()
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    # Generate unique report ID
    report_id = f"report_{int(datetime.now().timestamp())}_{uuid.uuid4().hex[:8]}"
    
    # Create report record
    db_report = Report(
        report_id=report_id,
        scan_id=report.scan_id,
        user_id=current_user.id,
        title=report.title,
        report_type=report.report_type,
        format=report.format,
        ai_generated=report.include_ai_analysis,
        status="generating"
    )
    
    db.add(db_report)
    db.commit()
    db.refresh(db_report)
    
    # Start report generation in background
    background_tasks.add_task(
        generate_report_task,
        report_id,
        report.scan_id,
        report.report_type,
        report.format,
        report.include_ai_analysis,
        report.custom_notes
    )
    
    return ReportResponse(
        id=db_report.id,
        report_id=db_report.report_id,
        scan_id=db_report.scan_id,
        title=db_report.title,
        report_type=db_report.report_type,
        format=db_report.format,
        summary=db_report.summary,
        executive_summary=db_report.executive_summary,
        technical_details=db_report.technical_details,
        recommendations=db_report.recommendations,
        file_path=db_report.file_path,
        file_size=db_report.file_size,
        ai_generated=db_report.ai_generated,
        ai_model=db_report.ai_model,
        created_at=db_report.created_at,
        generated_at=db_report.generated_at,
        status=db_report.status
    )

@router.get("/", response_model=ReportListResponse)
async def get_reports(
    page: int = 1,
    size: int = 20,
    report_type: Optional[str] = None,
    format: Optional[str] = None,
    status: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get list of reports"""
    
    query = db.query(Report).filter(Report.user_id == current_user.id)
    
    if report_type:
        query = query.filter(Report.report_type == report_type)
    
    if format:
        query = query.filter(Report.format == format)
    
    if status:
        query = query.filter(Report.status == status)
    
    total = query.count()
    reports = query.order_by(Report.created_at.desc()).offset((page - 1) * size).limit(size).all()
    
    # Convert SQLAlchemy objects to Pydantic models
    report_responses = []
    for report in reports:
        report_responses.append(ReportResponse(
            id=report.id,
            report_id=report.report_id,
            scan_id=report.scan_id,
            title=report.title,
            report_type=report.report_type,
            format=report.format,
            summary=report.summary,
            executive_summary=report.executive_summary,
            technical_details=report.technical_details,
            recommendations=report.recommendations,
            file_path=report.file_path,
            file_size=report.file_size,
            ai_generated=report.ai_generated,
            ai_model=report.ai_model,
            created_at=report.created_at,
            generated_at=report.generated_at,
            status=report.status
        ))
    
    return ReportListResponse(
        reports=report_responses,
        total=total,
        page=page,
        size=size
    )

@router.get("/{report_id}", response_model=ReportResponse)
async def get_report(
    report_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get specific report details"""
    
    report = db.query(Report).filter(
        Report.report_id == report_id,
        Report.user_id == current_user.id
    ).first()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found"
        )
    
    return ReportResponse(
        id=report.id,
        report_id=report.report_id,
        scan_id=report.scan_id,
        title=report.title,
        report_type=report.report_type,
        format=report.format,
        summary=report.summary,
        executive_summary=report.executive_summary,
        technical_details=report.technical_details,
        recommendations=report.recommendations,
        file_path=report.file_path,
        file_size=report.file_size,
        ai_generated=report.ai_generated,
        ai_model=report.ai_model,
        created_at=report.created_at,
        generated_at=report.generated_at,
        status=report.status
    )

@router.get("/{report_id}/view")
async def view_report(
    report_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """View report content"""
    from fastapi.responses import FileResponse
    
    # Get the report
    report = db.query(Report).filter(
        Report.report_id == report_id,
        Report.user_id == current_user.id
    ).first()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found"
        )
    
    if report.status != "completed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Report not ready for viewing"
        )
    
    if not report.file_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report file not found"
        )
    
    # The file is in the report-generator container, so we need to fetch it
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"http://report-generator:8001/report/{report_id}",
                timeout=30.0
            )
            if response.status_code == 200:
                from fastapi.responses import HTMLResponse
                return HTMLResponse(content=response.text)
            else:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Report file not found"
                )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch report: {str(e)}"
        )

@router.get("/{report_id}/download")
async def download_report(
    report_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Download report file"""
    from fastapi.responses import FileResponse
    import mimetypes
    
    report = db.query(Report).filter(
        Report.report_id == report_id,
        Report.user_id == current_user.id
    ).first()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found"
        )
    
    if report.status != "completed" or not report.file_path:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Report not ready for download"
        )
    
    # The file is in the report-generator container, so we need to fetch it
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"http://report-generator:8001/report/{report_id}",
                timeout=30.0
            )
            if response.status_code == 200:
                # Determine content type based on file extension
                file_extension = report.file_path.split('.')[-1].lower()
                content_type_map = {
                    'html': 'text/html',
                    'docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
                    'pdf': 'application/pdf'
                }
                content_type = content_type_map.get(file_extension, 'application/octet-stream')
                
                # Determine filename
                filename = f"{report.title.replace(' ', '_')}.{file_extension}"
                
                # Return the file content as a response
                from fastapi.responses import Response
                return Response(
                    content=response.content,
                    media_type=content_type,
                    headers={
                        "Content-Disposition": f"attachment; filename={filename}"
                    }
                )
            else:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Report file not found"
                )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to fetch report: {str(e)}"
        )

@router.delete("/{report_id}")
async def delete_report(
    report_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete a report"""
    
    report = db.query(Report).filter(
        Report.report_id == report_id,
        Report.user_id == current_user.id
    ).first()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found"
        )
    
    # TODO: Delete file from filesystem
    if report.file_path:
        import os
        try:
            os.remove(report.file_path)
        except:
            pass
    
    db.delete(report)
    db.commit()
    
    return {"message": "Report deleted successfully"}
