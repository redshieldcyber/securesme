#!/usr/bin/env python3
import subprocess
import json
import os
import shutil
import socket
from datetime import datetime
from urllib.parse import urlparse

class RedShieldScanner:
    def __init__(self, target, progress_callback=None):
        self.original_target = target
        self.target = self._normalize_target(target)
        self.domain = self._extract_domain(self.target)
        self.progress_callback = progress_callback
        self.logs = []
        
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
            'logs': [],
            'scan_details': {
                'nmap_completed': False,
                'nuclei_completed': False,
                'tools_found': {
                    'nmap': self.nmap_path is not None,
                    'nuclei': self.nuclei_path is not None
                }
            }
        }
    
    def add_log(self, message, level='info'):
        """Add log entry and update progress"""
        timestamp = datetime.now().strftime('%H:%M:%S')
        log_entry = f"[{timestamp}] {message}"
        # Append to the internal log list
        self.logs.append({'time': timestamp, 'message': message, 'level': level})
        self.results['logs'] = self.logs
        print(log_entry)
    
    def update_progress(self, progress, status):
        """Update progress via callback"""
        if self.progress_callback:
            # Pass the FULL logs list to the callback
            self.progress_callback(progress, status, self.logs)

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
            self.add_log(f"Checking if {self.domain} is reachable...", 'info')
            socket.gethostbyname(self.domain)
            self.add_log(f"✓ Target {self.domain} is reachable", 'success')
            return True
        except Exception as e:
            self.add_log(f"✗ Target {self.domain} is unreachable: {str(e)}", 'error')
            return False

    def run_nmap_scan(self):
        if not self.nmap_path:
            self.add_log("⚠ Nmap not found, skipping port scan", 'warning')
            return
        
        try:
            self.add_log(f"Starting Nmap scan on {self.domain}...", 'info')
            self.update_progress(20, f"Running port scan on {self.domain}...")
            
            # Service detection and common script scan
            cmd = [self.nmap_path, "-sV", "--script=banner", self.domain]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            ports_found = 0
            # Simple parsing for open ports
            for line in process.stdout.split('\n'):
                if "/tcp" in line and "open" in line:
                    port = line.split()[0]
                    self.add_log(f"  └─ Found open port: {port}", 'info')
                    self.results['findings'].append({
                        'severity': 'MEDIUM',
                        'title': f"Open Port Detected: {port}",
                        'description': f"Service details: {line}",
                        'category': 'Infrastructure'
                    })
                    self.results['risk_score'] += 10
                    ports_found += 1
            
            if ports_found == 0:
                self.add_log("  └─ No open ports detected", 'info')
            else:
                self.add_log(f"✓ Nmap scan completed - {ports_found} port(s) found", 'success')
            
            self.results['scan_details']['nmap_completed'] = True
            self.update_progress(40, "Port scan completed")
            
        except subprocess.TimeoutExpired:
            self.add_log("✗ Nmap scan timed out after 5 minutes", 'error')
        except Exception as e:
            self.add_log(f"✗ Nmap scan error: {str(e)}", 'error')

    def run_nuclei_scan(self):
        if not self.nuclei_path:
            self.add_log("⚠ Nuclei not found, skipping vulnerability scan", 'warning')
            return
        
        try:
            self.add_log(f"Starting Nuclei vulnerability scan on {self.target}...", 'info')
            self.update_progress(50, "Running vulnerability detection...")
            
            cmd = [self.nuclei_path, "-u", self.target, "-silent", "-jsonl"]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            
            vulns_found = 0
            for line in process.stdout.strip().split('\n'):
                if line:
                    try:
                        data = json.loads(line)
                        severity = data.get('info', {}).get('severity', 'LOW').upper()
                        vuln_name = data.get('info', {}).get('name', 'Unknown')
                        
                        self.add_log(f"  └─ [{severity}] {vuln_name}", 'warning' if severity in ['HIGH', 'CRITICAL'] else 'info')
                        
                        self.results['findings'].append({
                            'severity': severity,
                            'title': vuln_name,
                            'description': data.get('info', {}).get('description', 'N/A'),
                            'category': 'Vulnerability'
                        })
                        score_map = {'CRITICAL': 40, 'HIGH': 25, 'MEDIUM': 15, 'LOW': 5}
                        self.results['risk_score'] += score_map.get(severity, 0)
                        vulns_found += 1
                    except: 
                        continue
            
            if vulns_found == 0:
                self.add_log("  └─ No vulnerabilities detected", 'success')
            else:
                self.add_log(f"✓ Nuclei scan completed - {vulns_found} vulnerability(ies) found", 'success')
            
            self.results['scan_details']['nuclei_completed'] = True
            self.update_progress(80, "Vulnerability scan completed")
            
        except subprocess.TimeoutExpired:
            self.add_log("✗ Nuclei scan timed out after 10 minutes", 'error')
        except Exception as e:
            self.add_log(f"✗ Nuclei scan error: {str(e)}", 'error')

    def run_full_scan(self):
        self.add_log("=" * 50, 'info')
        self.add_log(f"RedShield Security Scan Started", 'info')
        self.add_log(f"Target: {self.original_target}", 'info')
        self.add_log("=" * 50, 'info')
        
        self.update_progress(5, "Verifying target reachability...")
        
        if not self.is_reachable():
            self.add_log("=" * 50, 'info')
            self.add_log("Scan failed - target unreachable", 'error')
            return {"error": f"Target {self.domain} is unreachable", "status": "failed", "logs": self.logs}
        
        self.update_progress(10, "Target verified, starting scans...")
        self.run_nmap_scan()
        self.run_nuclei_scan()
        
        self.results['risk_score'] = min(self.results['risk_score'], 100)
        
        self.add_log("=" * 50, 'info')
        self.add_log(f"Scan Summary:", 'info')
        self.add_log(f"  • Total Findings: {len(self.results['findings'])}", 'info')
        self.add_log(f"  • Risk Score: {self.results['risk_score']}/100", 'info')
        self.add_log("=" * 50, 'info')
        self.add_log("✓ Security scan completed successfully!", 'success')
        
        self.update_progress(85, "Scan completed, generating report...")
        
        return self.results