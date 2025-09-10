#!/usr/bin/env python3
"""
Network packet capture module using Scapy
"""
import logging
from scapy.all import sniff, IP, TCP, UDP
import time
import os
import sys

# Add the project root to the path to enable imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from preprocess.packet_parser import PacketParser
from alerts.alert_handler import AlertHandler
from utils.logger import setup_logger

class PacketSniffer:
    """
    Class responsible for capturing network packets using Scapy
    """
    def __init__(self, interface=None, filter_str=None, count=0):
        """
        Initialize the packet sniffer
        
        Args:
            interface (str): Network interface to sniff on (e.g., 'eth0')
            filter_str (str): BPF filter string (e.g., 'tcp port 80')
            count (int): Number of packets to capture (0 means infinite)
        """
        self.interface = interface
        self.filter_str = filter_str
        self.count = count
        self.parser = PacketParser()
        self.alert_handler = AlertHandler()
        self.logger = setup_logger("packet_sniffer", "logs/packet_sniffer.log")
        
    def packet_callback(self, packet):
        """
        Callback function for each captured packet
        
        Args:
            packet: The captured packet from Scapy
        """
        try:
            # Process the packet
            parsed_packet = self.parser.parse(packet)
            if parsed_packet:
                self.logger.debug(f"Captured packet: {parsed_packet}")
                
                # Forward parsed packet data for detection processing
                # This would typically be forwarded to a detection system
                # For now we'll just log it
                self.logger.info(f"Processed packet: {parsed_packet['summary']}")
                
        except Exception as e:
            self.logger.error(f"Error processing packet: {str(e)}")
            
    def start_capture(self):
        """
        Start capturing packets
        """
        self.logger.info(f"Starting packet capture on interface: {self.interface or 'default'}")
        self.logger.info(f"Filter: {self.filter_str or 'none'}")
        
        try:
            sniff(
                iface=self.interface,
                filter=self.filter_str,
                prn=self.packet_callback,
                count=self.count,
                store=0  # Don't store packets in memory
            )
        except KeyboardInterrupt:
            self.logger.info("Packet capture stopped by user")
        except Exception as e:
            self.logger.error(f"Error in packet capture: {str(e)}")
            
    def stop_capture(self):
        """
        Stop the packet capture
        """
        # Scapy's sniff function runs until completed, so this would need
        # to be implemented if running in a separate thread
        self.logger.info("Stopping packet capture")
        # Implementation would depend on how capture is started
        
if __name__ == "__main__":
    # Example usage
    sniffer = PacketSniffer(filter_str="tcp")
    sniffer.start_capture()
