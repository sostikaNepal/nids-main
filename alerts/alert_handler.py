#!/usr/bin/env python3
"""
Alert handling system for the NIDS
"""
import os
import sys
import json
import datetime
import logging

# Add project root to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.logger import setup_logger

class AlertHandler:
    """
    Class responsible for generating and managing alerts when threats are detected
    """
    def __init__(self, alert_log_file=None):
        """
        Initialize the alert handler
        
        Args:
            alert_log_file (str): Path to the alert log file
        """
        # Set default alert log file if not provided
        if alert_log_file is None:
            alert_log_file = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "logs", "alerts.log"
            )
        
        # Create directory if it doesn't exist
        os.makedirs(os.path.dirname(alert_log_file), exist_ok=True)
        
        self.alert_log_file = alert_log_file
        self.logger = setup_logger("alert_handler", alert_log_file)
        
        # Store recent alerts in memory for quick access
        self.recent_alerts = []
        self.max_recent_alerts = 100
    
    def trigger_alert(self, alert_data):
        """
        Trigger an alert based on detection results
        
        Args:
            alert_data (dict): Alert information including signature, packet data, etc.
        """
        try:
            # Add timestamp if not present
            if 'timestamp' not in alert_data:
                alert_data['timestamp'] = datetime.datetime.now().isoformat()
            
            # Generate a unique alert ID
            alert_id = f"alert_{alert_data['timestamp'].replace(':', '-').replace('.', '-')}"
            alert_data['alert_id'] = alert_id
            
            # Log the alert
            self.logger.warning(f"ALERT [{alert_data['severity']}]: {alert_data['signature_name']} - {alert_data.get('packet_data', {}).get('summary', 'No summary')}")
            
            # Save detailed alert to JSON file
            self._save_alert_to_file(alert_data)
            
            # Add to recent alerts list
            self._add_to_recent_alerts(alert_data)
            
            # In a real system, we might also:
            # - Send email notifications
            # - Send to SIEM system
            # - Trigger automated response
            # - Update dashboard via websocket
            
            return alert_id
            
        except Exception as e:
            self.logger.error(f"Error triggering alert: {str(e)}")
            return None
    
    def _save_alert_to_file(self, alert_data):
        """
        Save detailed alert information to a JSON file
        
        Args:
            alert_data (dict): Alert information
        """
        try:
            # Create alerts directory if it doesn't exist
            alerts_dir = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "logs", "detailed_alerts"
            )
            os.makedirs(alerts_dir, exist_ok=True)
            
            # Create unique filename based on timestamp
            filename = f"{alerts_dir}/{alert_data['alert_id']}.json"
            
            # Write alert data to file
            with open(filename, 'w') as f:
                json.dump(alert_data, f, indent=4)
                
        except Exception as e:
            self.logger.error(f"Error saving alert to file: {str(e)}")
    
    def _add_to_recent_alerts(self, alert_data):
        """
        Add alert to recent alerts list, maintaining max size
        
        Args:
            alert_data (dict): Alert information
        """
        self.recent_alerts.append(alert_data)
        if len(self.recent_alerts) > self.max_recent_alerts:
            self.recent_alerts.pop(0)  # Remove oldest alert
    
    def get_recent_alerts(self, limit=10):
        """
        Get the most recent alerts
        
        Args:
            limit (int): Maximum number of alerts to return
            
        Returns:
            list: List of recent alert dictionaries
        """
        return self.recent_alerts[-limit:] if limit < len(self.recent_alerts) else self.recent_alerts
    
    def get_alerts_by_severity(self, severity, limit=10):
        """
        Get alerts filtered by severity
        
        Args:
            severity (str): Severity level to filter by (e.g., 'high', 'medium', 'low')
            limit (int): Maximum number of alerts to return
            
        Returns:
            list: List of filtered alert dictionaries
        """
        filtered_alerts = [a for a in self.recent_alerts if a.get('severity') == severity]
        return filtered_alerts[-limit:] if limit < len(filtered_alerts) else filtered_alerts
