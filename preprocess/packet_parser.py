#!/usr/bin/env python3
"""
Packet parser module for extracting relevant information from network packets
"""
import logging
import datetime
from scapy.all import IP, TCP, UDP, ICMP, ARP, Ether
import os
import sys

# Add the project root to the path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.logger import setup_logger

class PacketParser:
    """
    Class responsible for parsing and extracting relevant information from network packets
    """
    def __init__(self):
        """Initialize the packet parser"""
        self.logger = setup_logger("packet_parser", "logs/packet_parser.log")
    
    def parse(self, packet):
        """
        Parse a network packet and extract relevant information
        
        Args:
            packet: A Scapy packet object
            
        Returns:
            dict: Dictionary containing parsed packet information
        """
        try:
            # Initialize empty packet info dictionary
            packet_info = {
                'timestamp': datetime.datetime.now().isoformat(),
                'protocol': None,
                'src_mac': None,
                'dst_mac': None,
                'src_ip': None,
                'dst_ip': None,
                'src_port': None,
                'dst_port': None,
                'length': len(packet),
                'summary': packet.summary(),
                'payload': None,
                'flags': None
            }
            
            # Extract Ethernet (Layer 2) information if available
            if Ether in packet:
                packet_info['src_mac'] = packet[Ether].src
                packet_info['dst_mac'] = packet[Ether].dst
            
            # Extract IP (Layer 3) information if available
            if IP in packet:
                packet_info['protocol'] = 'IP'
                packet_info['src_ip'] = packet[IP].src
                packet_info['dst_ip'] = packet[IP].dst
                
                # Extract Layer 4 protocol information
                if TCP in packet:
                    packet_info['protocol'] = 'TCP'
                    packet_info['src_port'] = packet[TCP].sport
                    packet_info['dst_port'] = packet[TCP].dport
                    packet_info['flags'] = self._parse_tcp_flags(packet[TCP])
                    if len(packet[TCP].payload) > 0:
                        packet_info['payload'] = str(packet[TCP].payload)[:100]  # First 100 chars
                
                elif UDP in packet:
                    packet_info['protocol'] = 'UDP'
                    packet_info['src_port'] = packet[UDP].sport
                    packet_info['dst_port'] = packet[UDP].dport
                    if len(packet[UDP].payload) > 0:
                        packet_info['payload'] = str(packet[UDP].payload)[:100]
                
                elif ICMP in packet:
                    packet_info['protocol'] = 'ICMP'
                    packet_info['icmp_type'] = packet[ICMP].type
                    packet_info['icmp_code'] = packet[ICMP].code
            
            # Extract ARP information
            elif ARP in packet:
                packet_info['protocol'] = 'ARP'
                packet_info['src_ip'] = packet[ARP].psrc
                packet_info['dst_ip'] = packet[ARP].pdst
                packet_info['src_mac'] = packet[ARP].hwsrc
                packet_info['dst_mac'] = packet[ARP].hwdst
                packet_info['arp_op'] = 'request' if packet[ARP].op == 1 else 'reply'
            
            return packet_info
            
        except Exception as e:
            self.logger.error(f"Error parsing packet: {str(e)}")
            return None
    
    def _parse_tcp_flags(self, tcp_layer):
        """
        Parse TCP flags into a human-readable format
        
        Args:
            tcp_layer: TCP layer from Scapy packet
            
        Returns:
            dict: Dictionary containing flag names and their values
        """
        flags = {
            'FIN': bool(tcp_layer.flags & 0x01),
            'SYN': bool(tcp_layer.flags & 0x02),
            'RST': bool(tcp_layer.flags & 0x04),
            'PSH': bool(tcp_layer.flags & 0x08),
            'ACK': bool(tcp_layer.flags & 0x10),
            'URG': bool(tcp_layer.flags & 0x20),
            'ECE': bool(tcp_layer.flags & 0x40),
            'CWR': bool(tcp_layer.flags & 0x80)
        }
        return flags
