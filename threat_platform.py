"""
AI-Powered Threat Intelligence Platform
Team: The Cyber Squad
File 1: threat_platform.py - Core threat detection system
"""

import asyncio
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass, asdict
import re
from collections import defaultdict, deque
import hashlib

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@dataclass
class ThreatEvent:
    """Represents a detected threat event"""
    timestamp: str
    threat_type: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    source_ip: str
    target_endpoint: str
    payload: str
    confidence_score: float
    is_blocked: bool
    details: Dict


class AnomalyDetector:
    """ML-based anomaly detection for zero-day threats"""
    
    def __init__(self):
        self.request_patterns = defaultdict(lambda: deque(maxlen=100))
        self.baseline_metrics = {}
        
    def analyze_traffic_pattern(self, ip: str, request_data: Dict) -> Dict:
        """Analyze traffic patterns for anomalies"""
        
        # Track request frequency
        self.request_patterns[ip].append({
            'timestamp': datetime.now().timestamp(),
            'path': request_data.get('path', ''),
            'method': request_data.get('method', ''),
            'size': len(str(request_data.get('payload', '')))
        })
        
        patterns = list(self.request_patterns[ip])
        
        # Anomaly indicators
        anomaly_score = 0.0
        anomalies = []
        
        # 1. Request frequency anomaly
        if len(patterns) > 10:
            time_diffs = [patterns[i]['timestamp'] - patterns[i-1]['timestamp'] 
                         for i in range(1, len(patterns))]
            avg_interval = sum(time_diffs) / len(time_diffs) if time_diffs else 0
            
            if avg_interval < 0.1:  # More than 10 requests per second
                anomaly_score += 0.3
                anomalies.append("High request frequency detected")
        
        # 2. Payload size anomaly
        if len(patterns) > 5:
            sizes = [p['size'] for p in patterns]
            avg_size = sum(sizes) / len(sizes)
            current_size = patterns[-1]['size']
            
            if current_size > avg_size * 3:
                anomaly_score += 0.2
                anomalies.append("Unusual payload size")
        
        # 3. Path diversity anomaly (scanning behavior)
        unique_paths = len(set(p['path'] for p in patterns))
        if unique_paths > len(patterns) * 0.8:  # 80% unique paths
            anomaly_score += 0.25
            anomalies.append("Potential scanning activity")
        
        return {
            'anomaly_score': min(anomaly_score, 1.0),
            'anomalies': anomalies,
            'is_anomalous': anomaly_score > 0.5
        }


class ThreatDetector:
    """Core threat detection module using pattern matching and ML"""
    
    def __init__(self):
        self.anomaly_detector = AnomalyDetector()
        self.blocked_ips = set()
        
        # Threat patterns
        self.sql_injection_patterns = [
            r"(\bUNION\b.*\bSELECT\b)",
            r"(\bOR\b\s+\d+\s*=\s*\d+)",
            r"(\bDROP\b.*\bTABLE\b)",
            r"(';--)",
            r"(\bEXEC\b.*\bxp_)",
            r"(@@version)",
            r"(\bINSERT\b.*\bINTO\b.*\bVALUES\b)"
        ]
        
        self.xss_patterns = [
            r"<script[^>]*>.*?</script>",
            r"javascript:",
            r"onerror\s*=",
            r"onload\s*=",
            r"<iframe",
            r"eval\s*\(",
            r"document\.cookie"
        ]
        
        self.path_traversal_patterns = [
            r"\.\./",
            r"\.\.\\",
            r"%2e%2e/",
            r"%2e%2e\\",
            r"/etc/passwd",
            r"C:\\Windows"
        ]
    
    def detect_sql_injection(self, payload: str) -> Dict:
        """Detect SQL injection attempts"""
        payload_lower = payload.lower()
        matches = []
        
        for pattern in self.sql_injection_patterns:
            if re.search(pattern, payload_lower, re.IGNORECASE):
                matches.append(pattern)
        
        if matches:
            return {
                'detected': True,
                'confidence': 0.9,
                'patterns_matched': matches,
                'severity': 'CRITICAL'
            }
        return {'detected': False}
    
    def detect_xss(self, payload: str) -> Dict:
        """Detect XSS attempts"""
        matches = []
        
        for pattern in self.xss_patterns:
            if re.search(pattern, payload, re.IGNORECASE):
                matches.append(pattern)
        
        if matches:
            return {
                'detected': True,
                'confidence': 0.85,
                'patterns_matched': matches,
                'severity': 'HIGH'
            }
        return {'detected': False}
    
    def detect_path_traversal(self, payload: str) -> Dict:
        """Detect path traversal attempts"""
        matches = []
        
        for pattern in self.path_traversal_patterns:
            if re.search(pattern, payload, re.IGNORECASE):
                matches.append(pattern)
        
        if matches:
            return {
                'detected': True,
                'confidence': 0.9,
                'patterns_matched': matches,
                'severity': 'HIGH'
            }
        return {'detected': False}
    
    def detect_ddos_pattern(self, ip: str) -> Dict:
        """Detect potential DDoS patterns"""
        patterns = self.anomaly_detector.request_patterns.get(ip, [])
        
        if len(patterns) > 50:  # More than 50 requests tracked
            recent_requests = [p for p in patterns 
                             if datetime.now().timestamp() - p['timestamp'] < 60]
            
            if len(recent_requests) > 30:  # 30+ requests in last minute
                return {
                    'detected': True,
                    'confidence': 0.8,
                    'request_count': len(recent_requests),
                    'severity': 'CRITICAL'
                }
        
        return {'detected': False}
    
    async def analyze_request(self, request_data: Dict) -> Optional[ThreatEvent]:
        """Main analysis function for incoming requests"""
        
        ip = request_data.get('source_ip', 'unknown')
        path = request_data.get('path', '')
        payload = request_data.get('payload', '')
        method = request_data.get('method', 'GET')
        
        # Check if IP is already blocked
        if ip in self.blocked_ips:
            return None
        
        # Combine all data for analysis
        full_payload = f"{path} {payload} {json.dumps(request_data.get('headers', {}))}"
        
        # Run all detection methods
        sql_result = self.detect_sql_injection(full_payload)
        xss_result = self.detect_xss(full_payload)
        path_traversal_result = self.detect_path_traversal(full_payload)
        ddos_result = self.detect_ddos_pattern(ip)
        
        # Run anomaly detection
        anomaly_result = self.anomaly_detector.analyze_traffic_pattern(ip, request_data)
        
        # Determine if threat detected
        threat_detected = None
        
        if sql_result.get('detected'):
            threat_detected = ThreatEvent(
                timestamp=datetime.now().isoformat(),
                threat_type='SQL_INJECTION',
                severity=sql_result['severity'],
                source_ip=ip,
                target_endpoint=path,
                payload=payload[:200],
                confidence_score=sql_result['confidence'],
                is_blocked=True,
                details=sql_result
            )
        
        elif xss_result.get('detected'):
            threat_detected = ThreatEvent(
                timestamp=datetime.now().isoformat(),
                threat_type='XSS',
                severity=xss_result['severity'],
                source_ip=ip,
                target_endpoint=path,
                payload=payload[:200],
                confidence_score=xss_result['confidence'],
                is_blocked=True,
                details=xss_result
            )
        
        elif path_traversal_result.get('detected'):
            threat_detected = ThreatEvent(
                timestamp=datetime.now().isoformat(),
                threat_type='PATH_TRAVERSAL',
                severity=path_traversal_result['severity'],
                source_ip=ip,
                target_endpoint=path,
                payload=payload[:200],
                confidence_score=path_traversal_result['confidence'],
                is_blocked=True,
                details=path_traversal_result
            )
        
        elif ddos_result.get('detected'):
            threat_detected = ThreatEvent(
                timestamp=datetime.now().isoformat(),
                threat_type='DDOS',
                severity=ddos_result['severity'],
                source_ip=ip,
                target_endpoint=path,
                payload='',
                confidence_score=ddos_result['confidence'],
                is_blocked=True,
                details=ddos_result
            )
        
        elif anomaly_result.get('is_anomalous'):
            threat_detected = ThreatEvent(
                timestamp=datetime.now().isoformat(),
                threat_type='ANOMALOUS_BEHAVIOR',
                severity='MEDIUM',
                source_ip=ip,
                target_endpoint=path,
                payload=payload[:200],
                confidence_score=anomaly_result['anomaly_score'],
                is_blocked=anomaly_result['anomaly_score'] > 0.7,
                details=anomaly_result
            )
        
        # Block IP if critical threat
        if threat_detected and threat_detected.is_blocked:
            self.blocked_ips.add(ip)
            logger.warning(f"IP {ip} blocked due to {threat_detected.threat_type}")
        
        return threat_detected


class AutomatedResponseEngine:
    """Handles automated responses to detected threats"""
    
    def __init__(self):
        self.response_log = []
    
    async def execute_response(self, threat: ThreatEvent) -> Dict:
        """Execute automated response based on threat type"""
        
        response_actions = []
        
        if threat.is_blocked:
            response_actions.append(f"BLOCKED IP: {threat.source_ip}")
            response_actions.append(f"LOGGED threat to database")
            
            if threat.severity == 'CRITICAL':
                response_actions.append("ELEVATED alert to security team")
                response_actions.append("INITIATED enhanced monitoring")
        else:
            response_actions.append(f"MONITORING IP: {threat.source_ip}")
        
        response = {
            'threat_id': hashlib.md5(f"{threat.timestamp}{threat.source_ip}".encode()).hexdigest()[:8],
            'actions_taken': response_actions,
            'timestamp': datetime.now().isoformat(),
            'status': 'SUCCESS'
        }
        
        self.response_log.append(response)
        logger.info(f"Response executed: {response_actions}")
        
        return response


class AlertingSystem:
    """Manages alerts and notifications"""
    
    def __init__(self):
        self.alerts = []
    
    async def send_alert(self, threat: ThreatEvent, response: Dict):
        """Send alert to administrators"""
        
        alert = {
            'alert_id': response['threat_id'],
            'timestamp': datetime.now().isoformat(),
            'severity': threat.severity,
            'threat_type': threat.threat_type,
            'source_ip': threat.source_ip,
            'target': threat.target_endpoint,
            'confidence': threat.confidence_score,
            'status': 'BLOCKED' if threat.is_blocked else 'MONITORED',
            'actions_taken': response['actions_taken']
        }
        
        self.alerts.append(alert)
        
        logger.info(f"🚨 ALERT SENT: {threat.threat_type} from {threat.source_ip}")
        logger.info(f"   Severity: {threat.severity} | Confidence: {threat.confidence_score:.2f}")
        
        return alert


class ThreatIntelligencePlatform:
    """Main platform orchestrator"""
    
    def __init__(self):
        self.detector = ThreatDetector()
        self.response_engine = AutomatedResponseEngine()
        self.alerting_system = AlertingSystem()
        self.stats = {
            'total_requests': 0,
            'threats_detected': 0,
            'threats_blocked': 0
        }
    
    async def process_request(self, request_data: Dict) -> Dict:
        """Process incoming request through the security pipeline"""
        
        self.stats['total_requests'] += 1
        
        # Detect threats
        threat = await self.detector.analyze_request(request_data)
        
        if threat:
            self.stats['threats_detected'] += 1
            
            if threat.is_blocked:
                self.stats['threats_blocked'] += 1
            
            # Execute automated response
            response = await self.response_engine.execute_response(threat)
            
            # Send alert
            alert = await self.alerting_system.send_alert(threat, response)
            
            return {
                'request_allowed': not threat.is_blocked,
                'threat_detected': True,
                'threat': asdict(threat),
                'response': response,
                'alert': alert
            }
        
        return {
            'request_allowed': True,
            'threat_detected': False
        }
    
    def get_dashboard_stats(self) -> Dict:
        """Get current statistics for dashboard"""
        return {
            'stats': self.stats,
            'blocked_ips': list(self.detector.blocked_ips),
            'recent_alerts': self.alerting_system.alerts[-10:],
            'response_log': self.response_engine.response_log[-10:]
        }


if __name__ == "__main__":
    print("✓ Threat Platform Module Loaded")
    print("  Import this module in flask_server.py")