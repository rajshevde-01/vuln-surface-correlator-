#!/usr/bin/env python3
import argparse
import sys
from core import VSCScanner
from reporter import VSCReporter

def main():
    parser = argparse.ArgumentParser(description="Vulnerability Surface Correlator (VSC)")
    parser.add_argument("--target", help="Target CIDR or IP", required=True)
    parser.add_argument("--config", default="config.example.yaml", help="Path to config file")
    args = parser.parse_args()

    print(f"[*] Initializing VSC Scanner with config: {args.config}")
    scanner = VSCScanner(args.config)
    
    print(f"[*] Starting scan on {args.target}...")
    findings = scanner.run_scan(args.target)
    
    if not findings:
        print("[+] No high-risk appliances identified.")
    else:
        VSCReporter.display_results(findings, scanner.kev_data)

if __name__ == "__main__":
    main()