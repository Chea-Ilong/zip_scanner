#!/usr/bin/env python3
"""
Flask Web Server for ZIP Security Inspector
Advanced content scanning with drag-and-drop HTML interface
"""

from flask import Flask, request, jsonify, send_from_directory
from werkzeug.utils import secure_filename
import os
import tempfile
from zip_scanner_engine import AdvancedZipScanner

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100MB max file size

scanner = AdvancedZipScanner()

@app.route('/')
def index():
    """Serve the HTML frontend"""
    return send_from_directory('.', 'zipreverse_web.html')

@app.route('/scan', methods=['POST'])
def scan_file():
    """Handle ZIP file upload and scanning"""
    try:
        # Check if file was uploaded
        if 'file' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        if not file.filename.lower().endswith('.zip'):
            return jsonify({'error': 'Only ZIP files are allowed'}), 400
        
        # Save file temporarily
        with tempfile.NamedTemporaryFile(delete=False, suffix='.zip') as tmp_file:
            file.save(tmp_file.name)
            tmp_path = tmp_file.name
        
        try:
            # Scan the file
            results = scanner.inspect_zip(tmp_path)
            
            if results['error']:
                return jsonify({'error': results['error']}), 400
            
            # Format response
            response = {
                'total_files': results['total_files'],
                'suspicious': [],
                'safe': results['safe']
            }
            
            # Add suspicious files with content warnings
            for item in results['suspicious']:
                suspicious_item = {
                    'filename': item['filename'],
                    'type': item['type'],
                    'size': item['size'],
                    'warnings': results['content_warnings'].get(item['filename'], [])
                }
                response['suspicious'].append(suspicious_item)
            
            return jsonify(response)
        
        finally:
            # Clean up temporary file
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/health')
def health():
    """Health check endpoint"""
    return jsonify({'status': 'ok'})

if __name__ == '__main__':
    print("\n" + "=" * 70)
    print("      ZIP Security Inspector - Web Server")
    print("=" * 70)
    print()
    print("🚀 Starting server...")
    print("📱 Open your browser and go to: http://localhost:5000")
    print("🔍 Drag and drop ZIP files to scan for malicious content")
    print()
    print("Press Ctrl+C to stop the server")
    print("=" * 70)
    print()
    
    app.run(debug=True, host='0.0.0.0', port=5000)
