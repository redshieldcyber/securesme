#!/usr/bin/env python3
import subprocess
import json
import os
import re
import sys
import socket
from datetime import datetime
from urllib.parse import urlparse

class RedShieldScanner:
    def __init__(self, target):
        self.original_target = target
        self.target = self._normalize_target(target)
        self.domain = self._extract_domain(self.target)
        
        # Security Guard: Prevent flag injection
        if self.domain.startswith('-'):
            raise ValueError("Invalid target format")

        self.results = {
            'target': self.original_target,
            'normalized_target': self.target,
            'scan_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'findings': [],
            'risk_score': 0,
            'scan_details': {
                'nmap_completed': False,
                'nuclei_completed': False,
                'ssl_completed': False
            }
        }
    
    def _normalize_target(self, target):
        target = target.strip()
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', target):
            return f'http://{target}'
        if not target.startswith(('http://', 'https://')):
            return f'https://{target}'
        return target
    
    def _extract_domain(self, url):
        parsed = urlparse(url)
        return parsed.netloc or parsed.path.split('/')[0]

    def is_reachable(self):
        """Verify target exists before wasting resources"""
        try:
            socket.gethostbyname(self.domain)
            return True
        except socket.gaierror:
            return False

    def run_nmap_scan(self):
        """Deep scan with service detection and default scripts"""
        print(f"[*] Deep Scanning ports on {self.domain}...", file=sys.stderr)
        try:
            # -sV: version detection, -sC: default scripts
            result = subprocess.run(
                ['nmap', '-Pn', '-sV', '-sC', '--top-ports', '100', self.domain],
                capture_output=True, text=True, timeout=300
            )
            output = result.stdout.lower()
            port_lines = [l for l in output.split('\n') if '/tcp' in l and 'open' in l]
            
            if port_lines:
                services = ", ".join([p.split()[2] for p in port_lines])
                self.results['findings'].append({
                    'severity': 'MEDIUM',
                    'title': f'Infrastructure: {len(port_lines)} Services Exposed',
                    'description': f'Active services found: {services}',
                    'category': 'Network'
                })
                self.results['risk_score'] += (len(port_lines) * 5)
            self.results['scan_details']['nmap_completed'] = True
        except Exception as e:
            print(f"[!] Nmap Error: {e}", file=sys.stderr)

    def run_nuclei_scan(self):
        """Aggressive vulnerability scan using CVE and Exposure tags"""
        print(f"[*] Running Nuclei on {self.target}...", file=sys.stderr)
        nuclei_path = "/home/barry/go/bin/nuclei" 
        
        try:
            # -tags forces Nuclei to check specific vulnerability databases
            result = subprocess.run(
                [nuclei_path, '-u', self.target, '-tags', 'cve,exposure,vulnerability', '-severity', 'low,medium,high,critical', '-silent', '-json'],
                capture_output=True, text=True, timeout=600
            )
            if result.stdout:
                for line in result.stdout.strip().split('\n'):
                    try:
                        vuln = json.loads(line)
                        severity = vuln.get('info', {}).get('severity', 'medium').upper()
                        self.results['findings'].append({
                            'severity': severity,
                            'title': vuln.get('info', {}).get('name'),
                            'description': vuln.get('info', {}).get('description', 'No description provided.'),
                            'category': 'Vulnerability'
                        })
                        
                        score_map = {'CRITICAL': 40, 'HIGH': 25, 'MEDIUM': 15, 'LOW': 5}
                        self.results['risk_score'] += score_map.get(severity, 0)
                    except: continue
            self.results['scan_details']['nuclei_completed'] = True
        except Exception as e:
            print(f"[!] Nuclei Error: {e}", file=sys.stderr)

    def run_full_scan(self):
        if not self.is_reachable():
            return {"error": "Target unreachable (DNS failure)", "status": "failed"}
            
        self.run_nmap_scan()
        self.run_nuclei_scan()
        
        # Cap risk score and set levels
        self.results['risk_score'] = min(self.results['risk_score'], 100)
        if self.results['risk_score'] >= 75: self.results['risk_level'] = "CRITICAL"
        elif self.results['risk_score'] >= 45: self.results['risk_level'] = "HIGH"
        elif self.results['risk_score'] > 0: self.results['risk_level'] = "MEDIUM"
        else: self.results['risk_level'] = "LOW"
            
        return self.results

if __name__ == "__main__":
    if len(sys.argv) > 1:
        scanner = RedShieldScanner(sys.argv[1])
        print(json.dumps(scanner.run_full_scan()))