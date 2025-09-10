# Network Intrusion Detection System (NIDS)

A robust system for real-time monitoring of network traffic to detect and respond to potential security threats and intrusions.

## Project Overview

This Network Intrusion Detection System (NIDS) is designed to monitor network traffic in real-time, identify potential security threats using signature-based detection, and alert administrators to suspicious activity through a web-based dashboard.

## Features

- **Modular Architecture**: Flexible and adaptable design for easy extension
- **Packet Capture**: Use Scapy to capture and analyze network packets
- **Signature-based Detection**: Detect known attack patterns like port scans or suspicious payloads
- **Real-time Alerting**: Generate and manage alerts for detected threats
- **Web Dashboard**: Flask-based interface to view and manage alerts

## Project Structure

```
NIDS/
├── alerts/                  # Alert handling system
│   └── alert_handler.py     # Manages alert generation and logging
├── capture/                 # Packet capture module
│   └── packet_sniffer.py    # Network packet capture using Scapy
├── config/                  # Configuration files
│   └── signatures.yaml      # Attack signatures definitions
├── dashboard/               # Web interface
│   ├── app.py               # Flask application
│   ├── static/              # Static assets
│   └── templates/           # HTML templates
├── detection/               # Threat detection modules
│   └── signature/           # Signature-based detection
│       └── matcher.py       # Signature matching implementation
├── logs/                    # Log files directory
├── preprocess/              # Packet preprocessing
│   └── packet_parser.py     # Extract and process packet information
├── utils/                   # Utility modules
│   └── logger.py            # Logging utilities
├── main.py                  # Main application entry point
└── requirements.txt         # Project dependencies
```

## Requirements

- Python 3.8+
- Scapy
- Flask
- Flask-SocketIO
- Other dependencies in requirements.txt

## Installation

1. Clone the repository:
   ```
   git clone <repository-url>
   cd NIDS
   ```

2. Install the required dependencies:
   ```
   pip install -r requirements.txt
   ```

3. Ensure you have the appropriate permissions for packet capture:
   - On Linux/macOS, you may need to run the application with sudo
   - On Windows, you may need to install WinPcap or Npcap

## Usage

### Starting the NIDS

Basic usage:
```
python main.py
```

Specify network interface and filter:
```
python main.py -i en0 -f "tcp port 80"
```

List available network interfaces:
```
python main.py --list-interfaces
```

For help on all available options:
```
python main.py --help
```

### Accessing the Dashboard

Once running, the dashboard can be accessed at:
```
http://127.0.0.1:5011
```

## Detection Capabilities

The system can detect various attacks including:
- TCP Port Scans
- ICMP Flood attacks
- SSH Brute Force attempts
- HTTP Directory Traversal
- DNS Amplification attacks
- ARP Spoofing
- FTP Brute Force attempts
- SMB Authentication Failures

## Extending the System

### Adding New Signatures

Add new attack signatures to `config/signatures.yaml` following the existing format.

### Custom Detection Modules

Create new detection modules in the `detection/` directory and integrate them with the main system.

## License

[Add your license information here]

## Acknowledgments

- Scapy project for packet manipulation capabilities
- Flask for the web framework
