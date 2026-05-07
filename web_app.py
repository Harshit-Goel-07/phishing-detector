"""
Production Flask Web Application & REST API
Provides web interface and API endpoints for phishing detection
"""

from flask import Flask, render_template_string, request, jsonify
from flask_cors import CORS
from phishing_detector import PhishingDetector, batch_classify
import logging
import json
from datetime import datetime
from functools import wraps
import os

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__)
CORS(app)

# Load models if available
MODEL_PATH = 'models/phishing_model.pkl'
SCALER_PATH = 'models/phishing_scaler.pkl'

if os.path.exists(MODEL_PATH) and os.path.exists(SCALER_PATH):
    detector = PhishingDetector(MODEL_PATH, SCALER_PATH)
    logger.info("Loaded ML-based detector with pre-trained model")
else:
    detector = PhishingDetector()
    logger.info("Using rule-based detector (no pre-trained model found)")

# Rate limiting decorator
def rate_limit(limit=100):
    """Simple rate limiting based on IP"""
    requests_log = {}
    
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            ip = request.remote_addr
            requests_log[ip] = requests_log.get(ip, 0) + 1
            
            if requests_log[ip] > limit:
                return jsonify({
                    'error': 'Rate limit exceeded',
                    'limit': limit
                }), 429
            
            return f(*args, **kwargs)
        return wrapped
    return decorator


# HTML Template for web interface
HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>Phishing Detection System</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
        }
        
        .header {
            text-align: center;
            color: white;
            margin-bottom: 40px;
            animation: slideDown 0.5s ease-out;
        }
        
        .header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.3);
        }
        
        .header p {
            font-size: 1.1em;
            opacity: 0.95;
        }
        
        .main-card {
            background: white;
            border-radius: 15px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            padding: 40px;
            margin-bottom: 30px;
            animation: slideUp 0.5s ease-out;
        }
        
        .input-section {
            margin-bottom: 30px;
        }
        
        .input-section label {
            display: block;
            font-weight: 600;
            margin-bottom: 10px;
            color: #333;
        }
        
        .input-group {
            display: flex;
            gap: 10px;
        }
        
        input[type="text"],
        textarea {
            flex: 1;
            padding: 12px 15px;
            border: 2px solid #e0e0e0;
            border-radius: 8px;
            font-size: 1em;
            transition: border-color 0.3s;
        }
        
        input[type="text"]:focus,
        textarea:focus {
            outline: none;
            border-color: #667eea;
        }
        
        .button-group {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
        }
        
        button {
            padding: 12px 25px;
            border: none;
            border-radius: 8px;
            font-size: 1em;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s;
        }
        
        .btn-primary {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
        }
        
        .btn-primary:hover {
            transform: translateY(-2px);
            box-shadow: 0 5px 20px rgba(102, 126, 234, 0.4);
        }
        
        .btn-secondary {
            background: #f5f5f5;
            color: #333;
            border: 2px solid #e0e0e0;
        }
        
        .btn-secondary:hover {
            background: #e0e0e0;
        }
        
        .results-section {
            margin-top: 30px;
            display: none;
        }
        
        .result-item {
            background: #f9f9f9;
            border-left: 5px solid #667eea;
            padding: 20px;
            margin-bottom: 15px;
            border-radius: 8px;
            animation: slideIn 0.3s ease-out;
        }
        
        .result-url {
            font-family: 'Courier New', monospace;
            word-break: break-all;
            background: white;
            padding: 10px;
            border-radius: 5px;
            margin: 10px 0;
            font-size: 0.9em;
        }
        
        .classification {
            display: inline-block;
            padding: 8px 15px;
            border-radius: 20px;
            font-weight: 600;
            margin: 10px 0;
            font-size: 0.95em;
        }
        
        .classification.SAFE {
            background: #c8e6c9;
            color: #2e7d32;
            border: 2px solid #2e7d32;
        }
        
        .classification.LOW_RISK {
            background: #fff9c4;
            color: #f57f17;
            border: 2px solid #f57f17;
        }
        
        .classification.MEDIUM_RISK {
            background: #ffe0b2;
            color: #e65100;
            border: 2px solid #e65100;
        }
        
        .classification.HIGH_RISK {
            background: #ffcdd2;
            color: #c62828;
            border: 2px solid #c62828;
        }
        
        .risk-factors {
            margin-top: 10px;
            padding: 10px;
            background: white;
            border-radius: 5px;
        }
        
        .risk-factors h4 {
            margin-bottom: 8px;
            color: #555;
        }
        
        .factor-item {
            padding: 5px 0;
            color: #666;
            font-size: 0.9em;
            border-bottom: 1px solid #eee;
        }
        
        .factor-item:last-child {
            border-bottom: none;
        }
        
        .loading {
            display: none;
            text-align: center;
            margin: 20px 0;
        }
        
        .spinner {
            border: 4px solid #f3f3f3;
            border-top: 4px solid #667eea;
            border-radius: 50%;
            width: 40px;
            height: 40px;
            animation: spin 1s linear infinite;
            margin: 0 auto;
        }
        
        .info-box {
            background: #e3f2fd;
            border-left: 4px solid #1976d2;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
            color: #0d47a1;
        }
        
        .error-box {
            background: #ffebee;
            border-left: 4px solid #d32f2f;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
            color: #b71c1c;
            display: none;
        }
        
        @keyframes slideDown {
            from {
                opacity: 0;
                transform: translateY(-20px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }
        
        @keyframes slideUp {
            from {
                opacity: 0;
                transform: translateY(20px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }
        
        @keyframes slideIn {
            from {
                opacity: 0;
                transform: translateX(-10px);
            }
            to {
                opacity: 1;
                transform: translateX(0);
            }
        }
        
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
        
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-top: 30px;
        }
        
        .stat-card {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 10px;
            text-align: center;
        }
        
        .stat-card h3 {
            font-size: 2em;
            margin-bottom: 5px;
        }
        
        .stat-card p {
            opacity: 0.9;
        }
        
        .api-info {
            background: #f5f5f5;
            padding: 20px;
            border-radius: 10px;
            margin-top: 30px;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
        }
        
        .api-info h3 {
            margin-bottom: 15px;
            color: #333;
        }
        
        .api-endpoint {
            background: white;
            padding: 10px;
            margin: 10px 0;
            border-left: 3px solid #667eea;
            border-radius: 3px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Phishing Detection System</h1>
            <p>Advanced URL Classification using Rule-Based & Machine Learning Approaches</p>
        </div>
        
        <div class="main-card">
            <div class="info-box">
                <strong>ℹ️ How it works:</strong> Enter one or multiple URLs separated by newlines. 
                The system will analyze each URL using advanced feature extraction and machine learning 
                to determine if it's safe or potentially malicious.
            </div>
            
            <div class="error-box" id="errorBox"></div>
            
            <div class="input-section">
                <label for="urlInput">Enter URLs (one per line):</label>
                <textarea id="urlInput" 
                          placeholder="https://www.google.com&#10;http://paypal.verify.com&#10;https://github.com"
                          rows="6"></textarea>
            </div>
            
            <div class="button-group">
                <button class="btn-primary" onclick="analyzeUrls()">Analyze URLs</button>
                <button class="btn-secondary" onclick="clearInput()">Clear</button>
                <button class="btn-secondary" onclick="loadExamples()">Load Examples</button>
            </div>
            
            <div class="loading" id="loading">
                <div class="spinner"></div>
                <p>Analyzing URLs...</p>
            </div>
            
            <div class="results-section" id="resultsSection">
                <h2>Analysis Results</h2>
                <div id="resultsContainer"></div>
            </div>
            
            <div class="stats" id="stats" style="display: none;">
                <div class="stat-card">
                    <h3 id="totalCount">0</h3>
                    <p>Total URLs</p>
                </div>
                <div class="stat-card">
                    <h3 id="safeCount">0</h3>
                    <p>Safe URLs</p>
                </div>
                <div class="stat-card">
                    <h3 id="riskCount">0</h3>
                    <p>At-Risk URLs</p>
                </div>
            </div>
        </div>
        
        <div class="main-card">
            <h2>📡 REST API Documentation</h2>
            <div class="api-info">
                <h3>Single URL Classification</h3>
                <div class="api-endpoint">
                    POST /api/classify
                    <br>
                    Content-Type: application/json
                    <br><br>
                    {
                    <br>&nbsp;&nbsp;"url": "https://www.google.com",
                    <br>&nbsp;&nbsp;"use_ml": true
                    <br>}
                </div>
                
                <h3>Batch Classification</h3>
                <div class="api-endpoint">
                    POST /api/classify-batch
                    <br>
                    Content-Type: application/json
                    <br><br>
                    {
                    <br>&nbsp;&nbsp;"urls": ["https://www.google.com", "http://phishing.com"]
                    <br>}
                </div>
                
                <h3>API Status</h3>
                <div class="api-endpoint">
                    GET /api/status
                    <br>
                    Returns: Model version, accuracy, and detector info
                </div>
            </div>
        </div>
    </div>
    
    <script>
        async function analyzeUrls() {
            const input = document.getElementById('urlInput').value.trim();
            
            if (!input) {
                showError('Please enter at least one URL');
                return;
            }
            
            const urls = input.split('\\n')
                .map(u => u.trim())
                .filter(u => u.length > 0);
            
            if (urls.length === 0) {
                showError('Please enter valid URLs');
                return;
            }
            
            showLoading(true);
            hideError();
            
            try {
                const response = await fetch('/api/classify-batch', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ urls: urls })
                });
                
                if (!response.ok) {
                    throw new Error(`HTTP error! status: ${response.status}`);
                }
                
                const data = await response.json();
                displayResults(data.results);
            } catch (error) {
                showError('Error analyzing URLs: ' + error.message);
            } finally {
                showLoading(false);
            }
        }
        
        function displayResults(results) {
            const container = document.getElementById('resultsContainer');
            const section = document.getElementById('resultsSection');
            const stats = document.getElementById('stats');
            
            container.innerHTML = '';
            
            let safeCount = 0;
            let riskCount = 0;
            
            results.forEach(result => {
                const riskClass = result.classification.replace(/_/g, '_');
                const html = `
                    <div class="result-item">
                        <div class="result-url">${escapeHtml(result.url)}</div>
                        <span class="classification ${riskClass}">
                            ${result.classification}
                        </span>
                        ${result.confidence !== null ? `
                            <div style="margin-top: 8px; font-size: 0.9em; color: #666;">
                                Confidence: ${(result.confidence * 100).toFixed(1)}%
                            </div>
                        ` : ''}
                        ${result.rule_based && result.rule_based.factors && result.rule_based.factors.length > 0 ? `
                            <div class="risk-factors">
                                <h4>Risk Factors:</h4>
                                ${result.rule_based.factors.map(f => 
                                    `<div class="factor-item">• ${escapeHtml(f)}</div>`
                                ).join('')}
                            </div>
                        ` : ''}
                    </div>
                `;
                
                container.innerHTML += html;
                
                if (result.classification === 'SAFE') {
                    safeCount++;
                } else if (result.classification !== 'ERROR') {
                    riskCount++;
                }
            });
            
            // Update stats
            document.getElementById('totalCount').textContent = results.length;
            document.getElementById('safeCount').textContent = safeCount;
            document.getElementById('riskCount').textContent = riskCount;
            
            section.style.display = 'block';
            stats.style.display = 'grid';
        }
        
        function showLoading(show) {
            document.getElementById('loading').style.display = show ? 'block' : 'none';
        }
        
        function showError(message) {
            const box = document.getElementById('errorBox');
            box.textContent = message;
            box.style.display = 'block';
        }
        
        function hideError() {
            document.getElementById('errorBox').style.display = 'none';
        }
        
        function clearInput() {
            document.getElementById('urlInput').value = '';
            document.getElementById('resultsSection').style.display = 'none';
            document.getElementById('stats').style.display = 'none';
            hideError();
        }
        
        function loadExamples() {
            document.getElementById('urlInput').value = 
                'https://www.google.com\\n' +
                'https://github.com/torvalds/linux\\n' +
                'http://paypa1.com/verify-account\\n' +
                'http://192.168.1.1:8080/verify.php\\n' +
                'http://apple-id.verification.cf';
        }
        
        function escapeHtml(text) {
            const map = {
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#039;'
            };
            return text.replace(/[&<>"']/g, m => map[m]);
        }
    </script>
</body>
</html>
"""


@app.route('/')
def index():
    """Serve web interface"""
    return render_template_string(HTML_TEMPLATE)


@app.route('/api/status', methods=['GET'])
def status():
    """API endpoint for system status"""
    return jsonify({
        'status': 'operational',
        'version': '1.0.0',
        'ml_model': os.path.exists(MODEL_PATH),
        'detector_type': 'hybrid' if os.path.exists(MODEL_PATH) else 'rule-based'
    })


@app.route('/api/classify', methods=['POST'])
@rate_limit(100)
def classify_single():
    """
    Classify a single URL
    
    Request JSON:
    {
        "url": "https://example.com",
        "use_ml": true
    }
    """
    try:
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({'error': 'Missing url parameter'}), 400
        
        url = data.get('url', '').strip()
        use_ml = data.get('use_ml', True)
        
        if not url:
            return jsonify({'error': 'URL cannot be empty'}), 400
        
        result = detector.classify_url(url, use_ml=use_ml)
        
        return jsonify({
            'success': True,
            'result': result
        })
    
    except Exception as e:
        logger.error(f"Classification error: {e}")
        return jsonify({
            'error': str(e)
        }), 500


@app.route('/api/classify-batch', methods=['POST'])
@rate_limit(100)
def classify_batch():
    """
    Classify multiple URLs
    
    Request JSON:
    {
        "urls": ["https://example.com", "http://phishing.com"]
    }
    """
    try:
        data = request.get_json()
        
        if not data or 'urls' not in data:
            return jsonify({'error': 'Missing urls parameter'}), 400
        
        urls = data.get('urls', [])
        
        if not isinstance(urls, list):
            return jsonify({'error': 'urls must be a list'}), 400
        
        if len(urls) == 0:
            return jsonify({'error': 'URLs list cannot be empty'}), 400
        
        if len(urls) > 100:
            return jsonify({'error': 'Maximum 100 URLs per request'}), 400
        
        results = batch_classify(urls, detector)
        
        return jsonify({
            'success': True,
            'count': len(results),
            'results': results
        })
    
    except Exception as e:
        logger.error(f"Batch classification error: {e}")
        return jsonify({
            'error': str(e)
        }), 500


@app.route('/api/docs', methods=['GET'])
def docs():
    """API documentation"""
    docs = {
        'endpoints': {
            '/api/status': {
                'method': 'GET',
                'description': 'Get system status',
                'response': {
                    'status': 'operational',
                    'ml_model': True,
                    'detector_type': 'hybrid'
                }
            },
            '/api/classify': {
                'method': 'POST',
                'description': 'Classify a single URL',
                'request': {
                    'url': 'string',
                    'use_ml': 'boolean (optional, default: true)'
                },
                'response': {
                    'success': True,
                    'result': {}
                }
            },
            '/api/classify-batch': {
                'method': 'POST',
                'description': 'Classify multiple URLs',
                'request': {
                    'urls': ['url1', 'url2']
                },
                'response': {
                    'success': True,
                    'count': 'int',
                    'results': []
                }
            }
        }
    }
    return jsonify(docs)


@app.errorhandler(404)
def not_found(error):
    """404 error handler"""
    return jsonify({'error': 'Not found'}), 404


@app.errorhandler(500)
def internal_error(error):
    """500 error handler"""
    return jsonify({'error': 'Internal server error'}), 500


if __name__ == '__main__':
    print("\n" + "="*80)
    print("PHISHING DETECTION SYSTEM - WEB SERVER")
    print("="*80)
    print("\n✓ Starting server on http://localhost:5000")
    print("✓ API Documentation: http://localhost:5000/api/docs")
    print("✓ Model Status: " + ("ML-based (hybrid)" if os.path.exists(MODEL_PATH) else "Rule-based only"))
    print("\n" + "="*80 + "\n")
    
    app.run(debug=False, host='0.0.0.0', port=5000, threaded=True)
