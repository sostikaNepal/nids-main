#!/usr/bin/env python3
"""
Flask-based web interface for the NIDS dashboard
"""
import os
import sys
import json
import datetime
from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO
import threading
import time

# Add project root to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from alerts.alert_handler import AlertHandler
from utils.logger import setup_logger

# Initialize Flask app
app = Flask(__name__)
app.config['SECRET_KEY'] = 'nids-dashboard-secret-key'
socketio = SocketIO(app)

# Initialize alert handler and logger
alert_handler = AlertHandler()
logger = setup_logger("dashboard", "logs/dashboard.log")

@app.route('/')
def index():
    """Render the main dashboard page"""
    return render_template('index.html')

@app.route('/alerts')
def alerts():
    """Render the alerts page"""
    return render_template('alerts.html')

@app.route('/api/alerts/recent')
def get_recent_alerts():
    """API endpoint to get recent alerts"""
    limit = request.args.get('limit', default=10, type=int)
    recent_alerts = alert_handler.get_recent_alerts(limit)
    return jsonify(recent_alerts)

@app.route('/api/alerts/severity/<severity>')
def get_alerts_by_severity(severity):
    """API endpoint to get alerts by severity"""
    limit = request.args.get('limit', default=10, type=int)
    alerts = alert_handler.get_alerts_by_severity(severity, limit)
    return jsonify(alerts)

@app.route('/api/alerts/detail/<alert_id>')
def get_alert_detail(alert_id):
    """API endpoint to get detailed alert information"""
    try:
        alert_file = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "logs", "detailed_alerts", f"{alert_id}.json"
        )
        
        if os.path.exists(alert_file):
            with open(alert_file, 'r') as f:
                alert_data = json.load(f)
            return jsonify(alert_data)
        else:
            return jsonify({"error": "Alert not found"}), 404
    except Exception as e:
        logger.error(f"Error getting alert detail: {str(e)}")
        return jsonify({"error": str(e)}), 500

def background_alert_monitor():
    """Background thread that checks for new alerts and emits them to connected clients"""
    last_alert_count = 0
    while True:
        try:
            current_alerts = alert_handler.get_recent_alerts(100)
            if len(current_alerts) > last_alert_count:
                # New alerts have been added
                new_alerts = current_alerts[last_alert_count:]
                last_alert_count = len(current_alerts)
                
                # Emit new alerts to connected clients
                for alert in new_alerts:
                    socketio.emit('new_alert', alert)
                    
                logger.info(f"Emitted {len(new_alerts)} new alerts to connected clients")
        except Exception as e:
            logger.error(f"Error in alert monitor: {str(e)}")
        
        # Sleep for a short period before checking again
        time.sleep(2)

@socketio.on('connect')
def handle_connect():
    """Handle client connection to WebSocket"""
    logger.info(f"Client connected: {request.sid}")

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection from WebSocket"""
    logger.info(f"Client disconnected: {request.sid}")

if __name__ == '__main__':
    # Start background alert monitor in a separate thread
    alert_thread = threading.Thread(target=background_alert_monitor, daemon=True)
    alert_thread.start()
    
    # Start the Flask server
    socketio.run(app, host='0.0.0.0', port=5011, debug=True)
