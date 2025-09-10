#!/usr/bin/env python3
"""
Main entry point for the Network Intrusion Detection System (NIDS)
"""
import os
import sys
import time
import argparse
import threading
import signal
from scapy.all import conf

# Add project root to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# Import NIDS modules
from capture.packet_sniffer import PacketSniffer
from preprocess.packet_parser import PacketParser
from detection.signature.matcher import SignatureMatcher
from alerts.alert_handler import AlertHandler
from utils.logger import setup_logger, ColoredLogger
from dashboard.app import app, socketio

# Setup logger
logger = ColoredLogger(setup_logger("nids_main", "logs/nids_main.log"))

# Global flag for controlling the application
running = True

def signal_handler(sig, frame):
    """Handle interrupt signals to gracefully shutdown the application"""
    global running
    logger.info("Shutdown signal received, stopping NIDS...")
    running = False
    sys.exit(0)

def start_dashboard(host='127.0.0.1', port=5011, debug=False):
    """Start the Flask dashboard"""
    logger.info(f"Starting dashboard on http://{host}:{port}")
    socketio.run(app, host=host, port=port, debug=debug)

def start_packet_capture(interface=None, filter_str=None):
    """Start packet capture using the PacketSniffer"""
    logger.info("Starting packet capture...")
    sniffer = PacketSniffer(interface=interface, filter_str=filter_str)
    sniffer.start_capture()

def parse_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(description='Network Intrusion Detection System')
    
    parser.add_argument('-i', '--interface', 
                        help='Network interface to capture packets on')
    
    parser.add_argument('-f', '--filter', 
                        help='BPF filter string (e.g., "tcp port 80")')
    
    parser.add_argument('--dashboard-host', default='127.0.0.1',
                        help='Host address for the dashboard (default: 127.0.0.1)')
    
    parser.add_argument('--dashboard-port', type=int, default=5011,
                        help='Port for the dashboard (default: 5011)')
    
    parser.add_argument('--debug', action='store_true',
                        help='Enable debug mode')
    
    parser.add_argument('--list-interfaces', action='store_true',
                        help='List available network interfaces and exit')
    
    return parser.parse_args()

def list_interfaces():
    """List available network interfaces"""
    logger.info("Available network interfaces:")
    for iface, iface_data in conf.ifaces.items():
        logger.info(f"- {iface}")
    
if __name__ == "__main__":
    # Register signal handler for graceful shutdown
    signal.signal(signal.SIGINT, signal_handler)
    
    # Parse command line arguments
    args = parse_arguments()
    
    # List interfaces if requested
    if args.list_interfaces:
        list_interfaces()
        sys.exit(0)
    
    # Create logs directory if it doesn't exist
    os.makedirs("logs", exist_ok=True)
    os.makedirs("logs/detailed_alerts", exist_ok=True)
    
    # Log startup information
    logger.info("Starting Network Intrusion Detection System (NIDS)")
    logger.info(f"Interface: {args.interface or 'default'}")
    logger.info(f"Filter: {args.filter or 'none'}")
    
    try:
        # Start the dashboard in a separate thread
        dashboard_thread = threading.Thread(
            target=start_dashboard,
            args=(args.dashboard_host, args.dashboard_port, args.debug),
            daemon=True
        )
        dashboard_thread.start()
        
        # Give the dashboard a moment to start up
        time.sleep(1)
        
        # Start packet capture in the main thread
        # This will block until interrupted
        start_packet_capture(args.interface, args.filter)
        
    except KeyboardInterrupt:
        logger.info("NIDS shutdown requested by user")
    except Exception as e:
        logger.error(f"Error in NIDS: {str(e)}")
    finally:
        logger.info("NIDS shutdown complete")
