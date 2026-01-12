#!/usr/bin/env python3
import subprocess
import json
import os
import re
import sys
import socket
import shutil  # Added to find tool paths dynamically
from datetime import datetime
from urllib.parse import urlparse

class RedShieldScanner:
    def __init__(self, target):
        self.original_target = target
        self.target = self._normalize_target(target)
        self.domain = self._extract_domain(self.target)
        
        # Safety Check
        if not self.domain or self.domain.startswith('-'):
            raise ValueError("Invalid target format")

        # Dynamically find tools
        self.nmap_path = shutil.which('nmap')
        self.nuclei_path = shutil.which('nuclei')

        self.results = {
            'target': self.original_target,
            'normalized_target': self.target,
            'scan_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'findings': [],
            'risk_score': 0,
            'scan_details': {
                'nmap_completed': False,
                'nuclei_completed': False,
                'tools_found': {
                    'nmap': self.nmap_path is not None,
                    'nuclei': self.nuclei_path is not None
                }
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
        try:
            socket.gethostbyname(self.domain)
            return True
        except (socket.gaierror, Exception):
            return False

    def run_nmap_scan(self):
        if not self.nmap_path:
            print("[!] Nmap not found in system PATH", file=sys.stderr)
            return

        print(f"[*] Scanning {self.domain} with Nmap...", file=sys.stderr)
        try:
            result = subprocess.run(
                [self.nmap_path, '-Pn', '-sV', '--top-ports', '50', self.domain],
                capture_output=True, text=True, timeout=120
            )
            output = result.stdout.lower()
            port_lines = [l for l in output.split('\n') if '/tcp' in l and 'open' in l]
            
            if port_lines:
                services = ", ".join([p.split()[2] for p in port_lines if len(p.split()) > 2])
                self.results['findings'].append({
                    'severity': 'MEDIUM',
                    'title': f'Infrastructure: {len(port_lines)} Services Exposed',
                    'description': f'Active services: {services}',
                    'category': 'Network'
                })
                self.results['risk_score'] += (len(port_lines) * 5)
            self.results['scan_details']['nmap_completed'] = True
        except Exception as e:
            print(f"[!] Nmap Error: {e}", file=sys.stderr)

    def run_nuclei_scan(self):
        if not self.nuclei_path:
            print("[!] Nuclei not found in system PATH", file=sys.stderr)
            return

        print(f"[*] Running Nuclei on {self.target}...", file=sys.stderr)
        try:
            # Note: Removed -tags for faster debugging, add back if needed
            cmd = [
                self.nuclei_path, '-u', self.target, 
                '-severity', 'low,medium,high,critical', 
                '-silent', '-json'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            if result.stdout:
                for line in result.stdout.strip().split('\n'):
                    try:
                        vuln = json.loads(line)
                        info = vuln.get('info', {})
                        severity = info.get('severity', 'medium').upper()
                        self.results['findings'].append({
                            'severity': severity,
                            'title': info.get('name'),
                            'description': info.get('description', 'N/A'),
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
            return {"error": f"DNS lookup failed for {self.domain}", "status": "failed"}
            
        self.run_nmap_scan()
        self.run_nuclei_scan()
        
        # Risk Score Calculation
        self.results['risk_score'] = min(self.results['risk_score'], 100)
        score = self.results['risk_score']
        if score >= 75: self.results['risk_level'] = "CRITICAL"
        elif score >= 45: self.results['risk_level'] = "HIGH"
        elif score > 0: self.results['risk_level'] = "MEDIUM"
        else: self.results['risk_level'] = "LOW"
            
        return self.results

if __name__ == "__main__":
    if len(sys.argv) > 1:
        scanner = RedShieldScanner(sys.argv[1])
        print(json.dumps(scanner.run_full_scan(), indent=2))