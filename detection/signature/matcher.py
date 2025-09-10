#!/usr/bin/env python3
"""
Signature-based detection system for identifying known attack patterns in network traffic
"""
import re
import yaml
import os
import sys
import json

# Add the project root to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from utils.logger import setup_logger
from alerts.alert_handler import AlertHandler

class SignatureMatcher:
    """
    Class responsible for matching packet data against known attack signatures
    """
    def __init__(self, signature_file=None):
        """
        Initialize the signature matcher
        
        Args:
            signature_file (str): Path to YAML file containing attack signatures
        """
        self.logger = setup_logger("signature_matcher", "logs/signature_detection.log")
        self.alert_handler = AlertHandler()
        
        # Default signature file path
        if signature_file is None:
            signature_file = os.path.join(
                os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                "config", "signatures.yaml"
            )
        
        self.signatures = self._load_signatures(signature_file)
        self.logger.info(f"Loaded {len(self.signatures)} attack signatures")
    
    def _load_signatures(self, signature_file):
        """
        Load attack signatures from a YAML file
        
        Args:
            signature_file (str): Path to signature file
            
        Returns:
            list: List of signature dictionaries
        """
        try:
            if os.path.exists(signature_file):
                with open(signature_file, 'r') as f:
                    signatures = yaml.safe_load(f)
                return signatures
            else:
                self.logger.warning(f"Signature file {signature_file} not found, using default signatures")
                # Return some default signatures if file not found
                return self._get_default_signatures()
        except Exception as e:
            self.logger.error(f"Error loading signatures: {str(e)}")
            return self._get_default_signatures()
    
    def _get_default_signatures(self):
        """
        Provide default signatures when no signature file is available
        
        Returns:
            list: List of default signature dictionaries
        """
        return [
            {
                "name": "TCP Port Scan",
                "description": "Detects TCP port scanning activity",
                "rule": {
                    "protocol": "TCP", 
                    "flags": {"SYN": True, "ACK": False}
                },
                "detection_logic": "frequency",
                "threshold": 5,
                "timeframe": 10,  # seconds
                "severity": "medium"
            },
            {
                "name": "ICMP Flood",
                "description": "Detects ICMP flood attacks",
                "rule": {
                    "protocol": "ICMP"
                },
                "detection_logic": "frequency",
                "threshold": 20,
                "timeframe": 10,  # seconds
                "severity": "medium"
            },
            {
                "name": "SSH Brute Force",
                "description": "Detects SSH brute force attempts",
                "rule": {
                    "protocol": "TCP", 
                    "dst_port": 22
                },
                "detection_logic": "frequency",
                "threshold": 5,
                "timeframe": 60,  # seconds
                "severity": "high"
            }
        ]
    
    def match(self, packet_data):
        """
        Match a packet against known signatures
        
        Args:
            packet_data (dict): Parsed packet data
            
        Returns:
            list: List of matched signature names, if any
        """
        matches = []
        
        try:
            for signature in self.signatures:
                if self._matches_signature(packet_data, signature['rule']):
                    self.logger.info(f"Signature match: {signature['name']} - {packet_data['summary']}")
                    matches.append(signature['name'])
                    
                    # Generate alert for the match
                    alert_data = {
                        "signature_name": signature['name'],
                        "signature_description": signature['description'],
                        "severity": signature['severity'],
                        "packet_data": packet_data,
                        "timestamp": packet_data['timestamp']
                    }
                    self.alert_handler.trigger_alert(alert_data)
            
            return matches
        
        except Exception as e:
            self.logger.error(f"Error matching signatures: {str(e)}")
            return []
    
    def _matches_signature(self, packet_data, rule):
        """
        Check if a packet matches a signature rule
        
        Args:
            packet_data (dict): Parsed packet data
            rule (dict): Signature rule to match against
            
        Returns:
            bool: True if the packet matches the rule, False otherwise
        """
        # Check each field in the rule
        for field, expected_value in rule.items():
            # Special handling for TCP flags
            if field == 'flags' and packet_data.get('flags'):
                for flag_name, flag_value in expected_value.items():
                    if packet_data['flags'].get(flag_name) != flag_value:
                        return False
            # Regular field matching
            elif packet_data.get(field) != expected_value:
                return False
        
        # If we've checked all fields and none failed, it's a match
        return True
