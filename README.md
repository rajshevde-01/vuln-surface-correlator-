# Vulnerability Surface Correlator (VSC)

## Overview
VSC is a production-grade SOC utility designed to bridge the gap between network discovery and threat intelligence. It scans internal subnets for high-value targets—specifically network appliances and enterprise management software—and correlates findings with the **CISA Known Exploited Vulnerabilities (KEV)** catalog.

## Features
- **Passive & Active Fingerprinting**: Identifies Zyxel firewalls, Zoho ManageEngine ServiceDesk Plus, and Desktop Central without intrusive exploitation.
- **Real-time KEV Integration**: Fetches the latest CISA KEV JSON feed to ensure alerts are based on current threat actor activity.
- **Risk Scoring**: Prioritizes assets based on exploitability, age of vulnerability, and asset type.
- **Multi-format Reporting**: Supports Console (Rich), JSON, and CSV outputs for SIEM ingestion.

## Setup
1. Clone the repository.
2. Install dependencies: `pip install -r requirements.txt`.
3. Configure your scan ranges in `config.yaml`.
4. Run the scanner: `python src/cli.py --scan`.

## CLI Usage
```bash
# Scan a specific CIDR
python src/cli.py --target 192.168.1.0/24

# Run with custom config and JSON output
python src/cli.py --config config.yaml --output json
```