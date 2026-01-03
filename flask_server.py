"""
Flask API Server with Threat Intelligence
Team: The Cyber Squad
File 3: flask_server.py - Web server with threat detection
"""

from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
import asyncio
from functools import wraps
import json
from datetime import datetime

app = Flask(__name__)
CORS(app)

platform = None


def init_platform():
    """Initialize threat intelligence platform"""
    global platform
    from threat_platform import ThreatIntelligencePlatform
    platform = ThreatIntelligencePlatform()
    print("✓ Threat Intelligence Platform initialized")


def threat_detection_middleware(f):
    """Decorator to apply threat detection"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        request_data = {
            'source_ip': request.remote_addr,
            'path': request.path,
            'method': request.method,
            'payload': '',
            'headers': dict(request.headers)
        }
        
        if request.method in ['POST', 'PUT']:
            if request.is_json:
                request_data['payload'] = json.dumps(request.get_json())
            else:
                request_data['payload'] = request.get_data(as_text=True)
        elif request.method == 'GET':
            request_data['payload'] = request.query_string.decode('utf-8')
        
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(platform.process_request(request_data))
        loop.close()
        
        if not result['request_allowed']:
            return jsonify({
                'error': 'Request blocked',
                'reason': 'Security threat detected',
                'threat_type': result['threat']['threat_type'],
                'threat_id': result['response']['threat_id']
            }), 403
        
        return f(*args, **kwargs)
    
    return decorated_function


DASHBOARD_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Threat Intelligence Dashboard</title>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: #fff;
            padding: 20px;
            min-height: 100vh;
        }
        .container { max-width: 1400px; margin: 0 auto; }
        h1 {
            text-align: center;
            margin-bottom: 30px;
            font-size: 2.5em;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.3);
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .stat-card {
            background: rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 25px;
            border: 1px solid rgba(255,255,255,0.2);
        }
        .stat-card h3 {
            font-size: 0.9em;
            opacity: 0.9;
            margin-bottom: 10px;
            text-transform: uppercase;
        }
        .stat-card .value {
            font-size: 2.5em;
            font-weight: bold;
        }
        .section {
            background: rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 25px;
            margin-bottom: 20px;
            border: 1px solid rgba(255,255,255,0.2);
        }
        .section h2 {
            margin-bottom: 20px;
            font-size: 1.5em;
        }
        .alert-item {
            background: rgba(255,255,255,0.05);
            border-left: 4px solid #ff4444;
            padding: 15px;
            margin-bottom: 10px;
            border-radius: 8px;
        }
        .alert-item.critical { border-left-color: #ff0000; }
        .alert-item.high { border-left-color: #ff6600; }
        .alert-item.medium { border-left-color: #ffaa00; }
        .badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: 600;
            margin-right: 8px;
        }
        .badge.critical { background: #ff0000; }
        .badge.high { background: #ff6600; }
        .badge.medium { background: #ffaa00; }
        .ip-list {
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
        }
        .ip-badge {
            background: rgba(255,68,68,0.3);
            padding: 8px 16px;
            border-radius: 20px;
            font-family: monospace;
            border: 1px solid rgba(255,68,68,0.5);
        }
        .timestamp {
            font-size: 0.85em;
            opacity: 0.7;
            margin-top: 5px;
        }
        .refresh-btn {
            position: fixed;
            bottom: 30px;
            right: 30px;
            background: #4CAF50;
            color: white;
            border: none;
            padding: 15px 30px;
            border-radius: 50px;
            cursor: pointer;
            font-size: 1em;
            font-weight: 600;
            box-shadow: 0 4px 15px rgba(0,0,0,0.3);
        }
        .refresh-btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(0,0,0,0.4);
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ AI Threat Intelligence Dashboard</h1>
        
        <div class="stats-grid">
            <div class="stat-card">
                <h3>Total Requests</h3>
                <div class="value">{{ stats.total_requests }}</div>
            </div>
            <div class="stat-card">
                <h3>Threats Detected</h3>
                <div class="value">{{ stats.threats_detected }}</div>
            </div>
            <div class="stat-card">
                <h3>Threats Blocked</h3>
                <div class="value">{{ stats.threats_blocked }}</div>
            </div>
            <div class="stat-card">
                <h3>Detection Rate</h3>
                <div class="value">{{ detection_rate }}%</div>
            </div>
        </div>
        
        <div class="section">
            <h2>🚫 Blocked IP Addresses ({{ blocked_ips|length }})</h2>
            <div class="ip-list">
                {% if blocked_ips %}
                    {% for ip in blocked_ips %}
                        <div class="ip-badge">{{ ip }}</div>
                    {% endfor %}
                {% else %}
                    <p style="opacity: 0.7;">No IPs currently blocked</p>
                {% endif %}
            </div>
        </div>
        
        <div class="section">
            <h2>🚨 Recent Alerts</h2>
            {% if recent_alerts %}
                {% for alert in recent_alerts %}
                    <div class="alert-item {{ alert.severity|lower }}">
                        <div>
                            <span class="badge {{ alert.severity|lower }}">{{ alert.severity }}</span>
                            <strong>{{ alert.threat_type }}</strong> from <code>{{ alert.source_ip }}</code>
                        </div>
                        <div style="margin-top: 8px; opacity: 0.9;">
                            Target: <code>{{ alert.target }}</code> | 
                            Confidence: {{ (alert.confidence * 100)|round }}% | 
                            Status: {{ alert.status }}
                        </div>
                        <div class="timestamp">{{ alert.timestamp }}</div>
                    </div>
                {% endfor %}
            {% else %}
                <p style="opacity: 0.7;">No recent alerts</p>
            {% endif %}
        </div>
        
        <button class="refresh-btn" onclick="location.reload()">🔄 Refresh</button>
    </div>
    
    <script>
        setTimeout(() => location.reload(), 5000);
    </script>
</body>
</html>
"""


@app.route('/')
def dashboard():
    """Main dashboard"""
    if platform is None:
        init_platform()
    
    stats_data = platform.get_dashboard_stats()
    
    detection_rate = 0
    if stats_data['stats']['total_requests'] > 0:
        detection_rate = round(
            (stats_data['stats']['threats_detected'] / 
             stats_data['stats']['total_requests']) * 100, 1
        )
    
    return render_template_string(
        DASHBOARD_HTML,
        stats=stats_data['stats'],
        blocked_ips=stats_data['blocked_ips'],
        recent_alerts=stats_data['recent_alerts'][::-1],
        detection_rate=detection_rate
    )


@app.route('/api/stats')
def api_stats():
    """API endpoint for statistics"""
    if platform is None:
        init_platform()
    return jsonify(platform.get_dashboard_stats())


@app.route('/api/login', methods=['POST'])
@threat_detection_middleware
def login():
    """Protected login endpoint"""
    data = request.get_json()
    return jsonify({
        'status': 'success',
        'message': 'Login endpoint',
        'username': data.get('username')
    })


@app.route('/api/users')
@threat_detection_middleware
def get_users():
    """Protected users endpoint"""
    return jsonify({
        'status': 'success',
        'users': [
            {'id': 1, 'name': 'Alice'},
            {'id': 2, 'name': 'Bob'}
        ]
    })


@app.route('/api/search')
@threat_detection_middleware
def search():
    """Protected search endpoint"""
    query = request.args.get('q', '')
    return jsonify({
        'status': 'success',
        'query': query,
        'results': []
    })


@app.route('/api/files')
@threat_detection_middleware
def get_files():
    """Protected files endpoint"""
    path = request.args.get('path', '/')
    return jsonify({
        'status': 'success',
        'path': path,
        'files': ['file1.txt', 'file2.txt']
    })


@app.route('/health')
def health():
    """Health check"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'platform': 'AI Threat Intelligence Platform'
    })


if __name__ == '__main__':
    print("=" * 60)
    print("AI-POWERED THREAT INTELLIGENCE PLATFORM")
    print("Team: The Cyber Squad")
    print("=" * 60)
    print("\nInitializing...")
    
    init_platform()
    
    print("\n✓ Platform ready")
    print("🌐 Dashboard: http://localhost:5000")
    print("📡 API Stats: http://localhost:5000/api/stats")
    print("\nProtected endpoints:")
    print("  • POST /api/login")
    print("  • GET  /api/users")
    print("  • GET  /api/search")
    print("  • GET  /api/files")
    print("\n" + "=" * 60 + "\n")
    
    app.run(debug=True, host='0.0.0.0', port=5000)