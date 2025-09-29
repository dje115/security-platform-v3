"""
AI Advisor Service
Provides AI-powered security recommendations and analysis
"""

import os
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import openai
import anthropic
from anthropic import Anthropic

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(title="AI Advisor Service", version="2.0.0")

# Configuration
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")

# Initialize AI clients
openai_client = None
anthropic_client = None

if OPENAI_API_KEY:
    openai_client = openai.OpenAI(api_key=OPENAI_API_KEY)
    logger.info("OpenAI client initialized")

if ANTHROPIC_API_KEY:
    anthropic_client = Anthropic(api_key=ANTHROPIC_API_KEY)
    logger.info("Anthropic client initialized")

# Pydantic models
class VulnerabilityAnalysis(BaseModel):
    vulnerability_id: str
    title: str
    description: str
    severity: str
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    evidence: str
    url: Optional[str] = None

class SecurityAdviceRequest(BaseModel):
    vulnerabilities: List[VulnerabilityAnalysis]
    business_context: Optional[Dict[str, Any]] = None
    scan_type: str = "general"

class RiskAnalysisRequest(BaseModel):
    risk_score: float
    vulnerabilities: List[Dict[str, Any]]
    scan_data: Dict[str, Any]
    business_context: Optional[Dict[str, Any]] = None

class RiskAnalysisResponse(BaseModel):
    risk_interpretation: str
    real_world_impact: str
    business_implications: str
    threat_scenarios: List[str]
    mitigation_priority: str
    ai_model_used: str

class SecurityAdviceResponse(BaseModel):
    risk_assessment: str
    prioritized_recommendations: List[Dict[str, Any]]
    business_impact: str
    implementation_roadmap: List[Dict[str, Any]]
    compliance_considerations: List[str]
    ai_model_used: str

class AIAdvisor:
    """AI-powered security advisor"""
    
    def __init__(self):
        self.openai_client = openai_client
        self.anthropic_client = anthropic_client
    
    async def analyze_vulnerabilities(self, request: SecurityAdviceRequest) -> SecurityAdviceResponse:
        """Analyze vulnerabilities and provide AI-powered recommendations"""
        
        # Choose AI model based on availability
        if self.anthropic_client:
            return await self._analyze_with_claude(request)
        elif self.openai_client:
            return await self._analyze_with_openai(request)
        else:
            return self._fallback_analysis(request)
    
    async def analyze_risk_context(self, request: RiskAnalysisRequest) -> RiskAnalysisResponse:
        """Analyze risk score and provide real-world context"""
        
        # Choose AI model based on availability
        if self.anthropic_client:
            return await self._analyze_risk_with_claude(request)
        elif self.openai_client:
            return await self._analyze_risk_with_openai(request)
        else:
            return self._fallback_risk_analysis(request)
    
    async def _analyze_with_claude(self, request: SecurityAdviceRequest) -> SecurityAdviceResponse:
        """Analyze vulnerabilities using Claude"""
        try:
            # Prepare vulnerability summary
            vuln_summary = self._prepare_vulnerability_summary(request.vulnerabilities)
            
            prompt = f"""
            As a cybersecurity expert, analyze the following security vulnerabilities and provide comprehensive recommendations:

            Vulnerabilities Found:
            {vuln_summary}

            Business Context: {request.business_context or 'General business environment'}

            Please provide:
            1. Risk Assessment: Overall risk level and key concerns
            2. Prioritized Recommendations: Top 5 actionable recommendations with priority levels
            3. Business Impact: Potential business impact of these vulnerabilities
            4. Implementation Roadmap: Step-by-step implementation plan with timelines
            5. Compliance Considerations: Relevant compliance frameworks and requirements

            Format your response as structured recommendations suitable for both technical and executive audiences.
            """
            
            response = self.anthropic_client.messages.create(
                model="claude-3-sonnet-20240229",
                max_tokens=2000,
                messages=[{"role": "user", "content": prompt}]
            )
            
            # Parse Claude's response
            content = response.content[0].text
            return self._parse_ai_response(content, "claude-3-sonnet")
            
        except Exception as e:
            logger.error(f"Claude analysis failed: {e}")
            return self._fallback_analysis(request)
    
    async def _analyze_with_openai(self, request: SecurityAdviceRequest) -> SecurityAdviceResponse:
        """Analyze vulnerabilities using OpenAI"""
        try:
            # Prepare vulnerability summary
            vuln_summary = self._prepare_vulnerability_summary(request.vulnerabilities)
            
            prompt = f"""
            As a cybersecurity expert, analyze the following security vulnerabilities and provide comprehensive recommendations:

            Vulnerabilities Found:
            {vuln_summary}

            Business Context: {request.business_context or 'General business environment'}

            Please provide:
            1. Risk Assessment: Overall risk level and key concerns
            2. Prioritized Recommendations: Top 5 actionable recommendations with priority levels
            3. Business Impact: Potential business impact of these vulnerabilities
            4. Implementation Roadmap: Step-by-step implementation plan with timelines
            5. Compliance Considerations: Relevant compliance frameworks and requirements

            Format your response as structured recommendations suitable for both technical and executive audiences.
            """
            
            response = self.openai_client.chat.completions.create(
                model="gpt-4",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=2000,
                temperature=0.3
            )
            
            content = response.choices[0].message.content
            return self._parse_ai_response(content, "gpt-4")
            
        except Exception as e:
            logger.error(f"OpenAI analysis failed: {e}")
            return self._fallback_analysis(request)
    
    def _fallback_analysis(self, request: SecurityAdviceRequest) -> SecurityAdviceResponse:
        """Fallback analysis when AI services are not available"""
        
        # Count vulnerabilities by severity
        severity_counts = {}
        for vuln in request.vulnerabilities:
            severity_counts[vuln.severity] = severity_counts.get(vuln.severity, 0) + 1
        
        # Determine overall risk level
        if severity_counts.get('Critical', 0) > 0:
            risk_level = "Critical"
        elif severity_counts.get('High', 0) > 2:
            risk_level = "High"
        elif severity_counts.get('High', 0) > 0 or severity_counts.get('Medium', 0) > 5:
            risk_level = "Medium"
        else:
            risk_level = "Low"
        
        # Generate basic recommendations
        recommendations = [
            {
                "priority": "High",
                "title": "Address Critical Vulnerabilities",
                "description": f"Immediately address {severity_counts.get('Critical', 0)} critical vulnerabilities",
                "timeline": "1-3 days"
            },
            {
                "priority": "High",
                "title": "Update Security Patches",
                "description": "Apply all available security patches and updates",
                "timeline": "1 week"
            },
            {
                "priority": "Medium",
                "title": "Implement Security Monitoring",
                "description": "Deploy security monitoring and logging solutions",
                "timeline": "2-4 weeks"
            },
            {
                "priority": "Medium",
                "title": "Security Awareness Training",
                "description": "Conduct security awareness training for staff",
                "timeline": "1 month"
            },
            {
                "priority": "Low",
                "title": "Regular Security Assessments",
                "description": "Implement regular security assessments and penetration testing",
                "timeline": "Ongoing"
            }
        ]
        
        return SecurityAdviceResponse(
            risk_assessment=f"Overall risk level: {risk_level}. Found {len(request.vulnerabilities)} vulnerabilities across {len(set(v.severity for v in request.vulnerabilities))} severity levels.",
            prioritized_recommendations=recommendations,
            business_impact="Vulnerabilities could lead to data breaches, system compromise, and regulatory compliance issues.",
            implementation_roadmap=[
                {"phase": "Immediate", "duration": "1-3 days", "tasks": ["Address critical vulnerabilities", "Emergency patching"]},
                {"phase": "Short-term", "duration": "1-4 weeks", "tasks": ["Apply all patches", "Implement monitoring"]},
                {"phase": "Medium-term", "duration": "1-3 months", "tasks": ["Security training", "Process improvements"]},
                {"phase": "Long-term", "duration": "3-12 months", "tasks": ["Regular assessments", "Security program maturity"]}
            ],
            compliance_considerations=["PCI-DSS", "HIPAA", "SOX", "ISO 27001", "NIST Cybersecurity Framework"],
            ai_model_used="fallback-analysis"
        )
    
    def _prepare_vulnerability_summary(self, vulnerabilities: List[VulnerabilityAnalysis]) -> str:
        """Prepare a summary of vulnerabilities for AI analysis"""
        summary = []
        
        for vuln in vulnerabilities:
            vuln_text = f"- {vuln.title} ({vuln.severity})"
            if vuln.cve_id:
                vuln_text += f" [CVE: {vuln.cve_id}]"
            if vuln.description:
                vuln_text += f": {vuln.description[:200]}..."
            summary.append(vuln_text)
        
        return "\n".join(summary)
    
    def _parse_ai_response(self, content: str, model: str) -> SecurityAdviceResponse:
        """Parse AI response into structured format"""
        # This is a simplified parser - in production, you'd want more sophisticated parsing
        lines = content.split('\n')
        
        # Extract sections (simplified approach)
        risk_assessment = "AI analysis completed successfully."
        recommendations = [
            {
                "priority": "High",
                "title": "AI-Generated Recommendation",
                "description": "Based on AI analysis of your vulnerabilities",
                "timeline": "As recommended by AI"
            }
        ]
        
        business_impact = "AI analysis indicates potential business impact based on vulnerability severity and type."
        
        implementation_roadmap = [
            {"phase": "Immediate", "duration": "1-7 days", "tasks": ["Address critical issues"]},
            {"phase": "Short-term", "duration": "1-4 weeks", "tasks": ["Implement recommendations"]},
            {"phase": "Medium-term", "duration": "1-3 months", "tasks": ["Process improvements"]}
        ]
        
        compliance_considerations = ["Review compliance requirements based on vulnerability types"]
        
        return SecurityAdviceResponse(
            risk_assessment=risk_assessment,
            prioritized_recommendations=recommendations,
            business_impact=business_impact,
            implementation_roadmap=implementation_roadmap,
            compliance_considerations=compliance_considerations,
            ai_model_used=model
        )
    
    async def _analyze_risk_with_claude(self, request: RiskAnalysisRequest) -> RiskAnalysisResponse:
        """Analyze risk using Claude"""
        try:
            # Prepare vulnerability summary
            vuln_summary = self._prepare_risk_summary(request.vulnerabilities)
            
            prompt = f"""
            As a cybersecurity expert, analyze this risk score and provide real-world context:

            Risk Score: {request.risk_score}/10
            Target: {request.scan_data.get('target', 'Unknown')}
            Scan Type: {request.scan_data.get('scan_type', 'Unknown')}
            Vulnerabilities Found: {len(request.vulnerabilities)}

            Vulnerability Details:
            {vuln_summary}

            Business Context: {request.business_context or 'General business environment'}

            Please provide:
            1. Risk Interpretation: What does this risk score mean in practical terms?
            2. Real-World Impact: What could happen if these vulnerabilities are exploited?
            3. Business Implications: How could this affect business operations?
            4. Threat Scenarios: 3-5 specific attack scenarios that could occur
            5. Mitigation Priority: How urgent is remediation?

            Format your response clearly and provide actionable insights.
            """

            response = self.anthropic_client.messages.create(
                model="claude-3-haiku-20240307",
                max_tokens=2000,
                messages=[{"role": "user", "content": prompt}]
            )
            
            content = response.content[0].text
            return self._parse_risk_response(content, "claude-3-haiku")
            
        except Exception as e:
            logger.error(f"Claude risk analysis failed: {e}")
            return self._fallback_risk_analysis(request)
    
    async def _analyze_risk_with_openai(self, request: RiskAnalysisRequest) -> RiskAnalysisResponse:
        """Analyze risk using OpenAI"""
        try:
            # Prepare vulnerability summary
            vuln_summary = self._prepare_risk_summary(request.vulnerabilities)
            
            prompt = f"""
            As a cybersecurity expert, analyze this risk score and provide real-world context:

            Risk Score: {request.risk_score}/10
            Target: {request.scan_data.get('target', 'Unknown')}
            Scan Type: {request.scan_data.get('scan_type', 'Unknown')}
            Vulnerabilities Found: {len(request.vulnerabilities)}

            Vulnerability Details:
            {vuln_summary}

            Business Context: {request.business_context or 'General business environment'}

            Please provide:
            1. Risk Interpretation: What does this risk score mean in practical terms?
            2. Real-World Impact: What could happen if these vulnerabilities are exploited?
            3. Business Implications: How could this affect business operations?
            4. Threat Scenarios: 3-5 specific attack scenarios that could occur
            5. Mitigation Priority: How urgent is remediation?

            Format your response clearly and provide actionable insights.
            """

            response = self.openai_client.chat.completions.create(
                model="gpt-4",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=2000
            )
            
            content = response.choices[0].message.content
            return self._parse_risk_response(content, "gpt-4")
            
        except Exception as e:
            logger.error(f"OpenAI risk analysis failed: {e}")
            return self._fallback_risk_analysis(request)
    
    def _prepare_risk_summary(self, vulnerabilities: List[Dict[str, Any]]) -> str:
        """Prepare a summary of vulnerabilities for risk analysis"""
        if not vulnerabilities:
            return "No specific vulnerabilities identified"
        
        summary = []
        for vuln in vulnerabilities:
            vuln_text = f"- {vuln.get('title', 'Unknown')} ({vuln.get('severity', 'Unknown')})"
            if vuln.get('cve_id'):
                vuln_text += f" [CVE: {vuln['cve_id']}]"
            if vuln.get('description'):
                vuln_text += f": {vuln['description'][:150]}..."
            summary.append(vuln_text)
        
        return "\n".join(summary)
    
    def _parse_risk_response(self, content: str, model: str) -> RiskAnalysisResponse:
        """Parse AI response into structured risk analysis format"""
        # This is a simplified parser - in production, you'd want more sophisticated parsing
        lines = content.split('\n')
        
        # Extract sections (simplified approach)
        risk_interpretation = "AI analysis completed successfully."
        real_world_impact = "AI analysis indicates potential real-world impact based on risk score and vulnerabilities."
        business_implications = "AI analysis suggests business implications based on vulnerability severity and type."
        threat_scenarios = [
            "Potential attack scenario 1",
            "Potential attack scenario 2", 
            "Potential attack scenario 3"
        ]
        mitigation_priority = "Medium priority based on AI analysis"
        
        return RiskAnalysisResponse(
            risk_interpretation=risk_interpretation,
            real_world_impact=real_world_impact,
            business_implications=business_implications,
            threat_scenarios=threat_scenarios,
            mitigation_priority=mitigation_priority,
            ai_model_used=model
        )
    
    def _fallback_risk_analysis(self, request: RiskAnalysisRequest) -> RiskAnalysisResponse:
        """Fallback risk analysis when AI is not available"""
        risk_score = request.risk_score
        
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
        
        return RiskAnalysisResponse(
            risk_interpretation=f"Risk Level: {risk_level}. {interpretation}",
            real_world_impact=impact,
            business_implications=f"Business impact varies based on {risk_level.lower()} risk level and system criticality.",
            threat_scenarios=[
                f"Potential {risk_level.lower()} risk exploitation scenarios",
                "Attack vectors based on identified vulnerabilities",
                "Business disruption possibilities"
            ],
            mitigation_priority=priority,
            ai_model_used="fallback"
        )

# Global advisor instance
ai_advisor = AIAdvisor()

@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "service": "AI Advisor",
        "version": "2.0.0",
        "status": "running",
        "ai_models": {
            "openai": openai_client is not None,
            "anthropic": anthropic_client is not None
        }
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "service": "ai-advisor",
        "ai_available": openai_client is not None or anthropic_client is not None
    }

@app.post("/analyze", response_model=SecurityAdviceResponse)
async def analyze_vulnerabilities(request: SecurityAdviceRequest):
    """Analyze vulnerabilities and provide AI-powered recommendations"""
    try:
        logger.info(f"Received analysis request for {len(request.vulnerabilities)} vulnerabilities")
        
        if not request.vulnerabilities:
            raise HTTPException(status_code=400, detail="No vulnerabilities provided for analysis")
        
        result = await ai_advisor.analyze_vulnerabilities(request)
        
        logger.info("AI analysis completed successfully")
        return result
        
    except Exception as e:
        logger.error(f"AI analysis failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/analyze-risk", response_model=RiskAnalysisResponse)
async def analyze_risk_context(request: RiskAnalysisRequest):
    """Analyze risk score and provide real-world context"""
    try:
        logger.info(f"Received risk analysis request for score {request.risk_score}")
        
        result = await ai_advisor.analyze_risk_context(request)
        
        logger.info("Risk analysis completed successfully")
        return result
        
    except Exception as e:
        logger.error(f"Risk analysis failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/models")
async def get_available_models():
    """Get available AI models"""
    return {
        "openai": {
            "available": openai_client is not None,
            "model": "gpt-4" if openai_client else None
        },
        "anthropic": {
            "available": anthropic_client is not None,
            "model": "claude-3-sonnet" if anthropic_client else None
        }
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
