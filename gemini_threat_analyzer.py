"""
Gemini AI-Powered Threat Analyzer
Team: The Cyber Squad
File 2: gemini_threat_analyzer.py - AI threat analysis using Google Gemini
"""

import json
import logging
from typing import Dict, List, Optional
from dataclasses import dataclass
import os
import re

logger = logging.getLogger(__name__)

# Try to import Gemini, but work without it if not available
try:
    import google.generativeai as genai
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False
    logger.warning("google-generativeai not installed. Run: pip install google-generativeai")


@dataclass
class ThreatAnalysis:
    """Result from Gemini threat analysis"""
    threat_likelihood: str
    threat_types: List[str]
    explanation: str
    recommended_actions: List[str]
    confidence: float


class GeminiThreatAnalyzer:
    """Advanced threat analysis using Google Gemini"""
    
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv('GEMINI_API_KEY')
        
        if not GEMINI_AVAILABLE:
            logger.warning("Gemini library not available. Using simulation mode.")
            self.simulation_mode = True
        elif not self.api_key:
            logger.warning("No Gemini API key provided. Using simulation mode.")
            self.simulation_mode = True
        else:
            try:
                genai.configure(api_key=self.api_key)
                self.model = genai.GenerativeModel('gemini-pro')
                self.simulation_mode = False
                logger.info("✓ Gemini API initialized")
            except Exception as e:
                logger.error(f"Failed to initialize Gemini: {e}")
                self.simulation_mode = True
    
    def _simulate_response(self, prompt: str) -> str:
        """Simulate Gemini response"""
        
        if "SQL" in prompt or "injection" in prompt.lower():
            return json.dumps({
                "threat_likelihood": "CRITICAL",
                "threat_types": ["SQL_INJECTION", "DATABASE_MANIPULATION"],
                "explanation": "SQL injection detected. Attacker attempting to manipulate database queries using UNION and SELECT statements.",
                "recommended_actions": [
                    "Block source IP immediately",
                    "Review database query parameterization",
                    "Check logs for successful breaches",
                    "Implement prepared statements"
                ],
                "confidence": 0.95
            })
        
        elif "script" in prompt.lower() or "xss" in prompt.lower():
            return json.dumps({
                "threat_likelihood": "HIGH",
                "threat_types": ["XSS", "CODE_INJECTION"],
                "explanation": "Cross-site scripting attempt. Malicious JavaScript could steal session tokens or perform unauthorized actions.",
                "recommended_actions": [
                    "Block request and source IP",
                    "Sanitize user inputs",
                    "Implement Content Security Policy",
                    "Use XSS protection headers"
                ],
                "confidence": 0.88
            })
        
        elif "../" in prompt or "traversal" in prompt.lower():
            return json.dumps({
                "threat_likelihood": "HIGH",
                "threat_types": ["PATH_TRAVERSAL", "UNAUTHORIZED_ACCESS"],
                "explanation": "Path traversal attack detected. Attempt to access files outside intended directory structure.",
                "recommended_actions": [
                    "Block source IP",
                    "Validate and sanitize file paths",
                    "Implement access controls",
                    "Use path whitelisting"
                ],
                "confidence": 0.92
            })
        
        else:
            return json.dumps({
                "threat_likelihood": "LOW",
                "threat_types": [],
                "explanation": "Request appears normal with no obvious threat indicators.",
                "recommended_actions": [
                    "Continue monitoring",
                    "Log for pattern analysis"
                ],
                "confidence": 0.70
            })
    
    def _call_gemini_api(self, prompt: str) -> str:
        """Call Gemini API"""
        
        if self.simulation_mode:
            return self._simulate_response(prompt)
        
        try:
            response = self.model.generate_content(prompt)
            return response.text
        except Exception as e:
            logger.error(f"Gemini API error: {e}")
            return self._simulate_response(prompt)
    
    async def analyze_threat(self, request_data: Dict, initial_detection: Dict) -> ThreatAnalysis:
        """Perform deep analysis using Gemini"""
        
        prompt = f"""You are a cybersecurity expert. Analyze this web request:

REQUEST:
- IP: {request_data.get('source_ip')}
- Path: {request_data.get('path')}
- Method: {request_data.get('method')}
- Payload: {request_data.get('payload', '')[:500]}

INITIAL DETECTION:
{json.dumps(initial_detection, indent=2)}

Respond with JSON only:
{{
    "threat_likelihood": "LOW|MEDIUM|HIGH|CRITICAL",
    "threat_types": ["type1", "type2"],
    "explanation": "detailed explanation",
    "recommended_actions": ["action1", "action2"],
    "confidence": 0.0-1.0
}}"""
        
        try:
            response_text = self._call_gemini_api(prompt)
            
            # Parse JSON
            try:
                analysis_data = json.loads(response_text)
            except json.JSONDecodeError:
                json_match = re.search(r'\{.*\}', response_text, re.DOTALL)
                if json_match:
                    analysis_data = json.loads(json_match.group())
                else:
                    analysis_data = {
                        "threat_likelihood": "MEDIUM",
                        "threat_types": ["UNKNOWN"],
                        "explanation": response_text[:500],
                        "recommended_actions": ["Review manually"],
                        "confidence": 0.6
                    }
            
            return ThreatAnalysis(
                threat_likelihood=analysis_data.get('threat_likelihood', 'UNKNOWN'),
                threat_types=analysis_data.get('threat_types', []),
                explanation=analysis_data.get('explanation', ''),
                recommended_actions=analysis_data.get('recommended_actions', []),
                confidence=analysis_data.get('confidence', 0.5)
            )
        
        except Exception as e:
            logger.error(f"Analysis error: {e}")
            return ThreatAnalysis(
                threat_likelihood='UNKNOWN',
                threat_types=[],
                explanation='Unable to perform analysis',
                recommended_actions=['Review manually'],
                confidence=0.0
            )


if __name__ == "__main__":
    print("✓ Gemini Threat Analyzer Module Loaded")
    print("  Set GEMINI_API_KEY environment variable to use real API")
    print("  Otherwise runs in simulation mode")