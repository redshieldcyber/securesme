#!/usr/bin/env python3
import subprocess
import json
import os
import re
import sys
import socket
import shutil
from datetime import datetime
from urllib.parse import urlparse

class RedShieldScanner:
    def __init__(self, target):
        self.original_target = target
        self.target = self._normalize_target(target)
        self.domain = self._extract_domain(self.target)
        
        if not self.domain or self.domain.startswith('-'):
            raise ValueError("Invalid target format")

        # Environment-aware tool paths
        self.nmap_path = os.getenv('NMAP_PATH', shutil.which('nmap'))
        self.nuclei_path = os.getenv('NUCLEI_PATH', shutil.which('nuclei'))

        self.results = {
            'target': self.original_target,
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
        if not target.startswith(('http://', 'https://')):
            return f"http://{target}"
        return target

    def _extract_domain(self, target):
        try:
            parsed = urlparse(target)
            return parsed.netloc or parsed.path.split('/')[0]
        except: return None

    def is_reachable(self):
        try:
            socket.gethostbyname(self.domain)
            return True
        except: return False

    def run_nmap_scan(self):
        if not self.nmap_path: return
        try:
            # Service detection and common script scan
            cmd = [self.nmap_path, "-sV", "--script=banner", self.domain]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            # Simple parsing for open ports
            for line in process.stdout.split('\n'):
                if "/tcp" in line and "open" in line:
                    self.results['findings'].append({
                        'severity': 'MEDIUM',
                        'title': f"Open Port Detected: {line.split()[0]}",
                        'description': f"Service details: {line}",
                        'category': 'Infrastructure'
                    })
                    self.results['risk_score'] += 10
            self.results['scan_details']['nmap_completed'] = True
        except Exception as e:
            print(f"[!] Nmap Error: {e}", file=sys.stderr)

    def run_nuclei_scan(self):
        if not self.nuclei_path: return
        try:
            cmd = [self.nuclei_path, "-u", self.target, "-silent", "-jsonl"]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            
            for line in process.stdout.strip().split('\n'):
                if line:
                    try:
                        data = json.loads(line)
                        severity = data.get('info', {}).get('severity', 'LOW').upper()
                        self.results['findings'].append({
                            'severity': severity,
                            'title': data.get('info', {}).get('name'),
                            'description': data.get('info', {}).get('description', 'N/A'),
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
            return {"error": f"Target {self.domain} is unreachable", "status": "failed"}
        self.run_nmap_scan()
        self.run_nuclei_scan()
        self.results['risk_score'] = min(self.results['risk_score'], 100)
        return self.results