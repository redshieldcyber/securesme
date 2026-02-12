#!/usr/bin/env python3
import subprocess
import json
import os
import shutil
import socket
from datetime import datetime
from urllib.parse import urlparse

# SECURITY: Import validator to prevent command injection and SSRF
from validators import validate_scan_target, ValidationError

class RedShieldScanner:
    def __init__(self, target, progress_callback=None):
        self.original_target = target
        self.progress_callback = progress_callback
        self.logs = []
        
        # CRITICAL SECURITY FIX: Validate target BEFORE any processing
        # This prevents:
        # - Command injection (e.g., "google.com; rm -rf /")
        # - SSRF attacks (e.g., "127.0.0.1", "169.254.169.254")
        # - DNS rebinding attacks
        # - Path traversal attempts
        try:
            validated_target = validate_scan_target(target)
            self.target = self._normalize_target(validated_target)
            self.domain = self._extract_domain(self.target)
        except ValidationError as e:
            raise ValueError(f"Security validation failed: {str(e)}")
        
        if not self.domain or self.domain.startswith('-'):
            raise ValueError("Invalid target format after validation")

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
                },
                'templates_used': [],
                'severity_breakdown': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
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
            self.add_log(f"Target {self.domain} is reachable", 'success')
            return True
        except Exception as e:
            self.add_log(f"Target {self.domain} is unreachable: {str(e)}", 'error')
            return False

    def run_nmap_scan(self):
        if not self.nmap_path:
            self.add_log("Nmap not found, skipping port scan", 'warning')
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
                    self.add_log(f"Found open port: {port}", 'info')
                    self.results['findings'].append({
                        'severity': 'MEDIUM',
                        'title': f"Open Port Detected: {port}",
                        'description': f"Service details: {line}",
                        'category': 'Infrastructure'
                    })
                    self.results['risk_score'] += 10
                    self.results['scan_details']['severity_breakdown']['MEDIUM'] += 1
                    ports_found += 1
            
            if ports_found == 0:
                self.add_log("No open ports detected", 'info')
            else:
                self.add_log(f"Nmap scan completed - {ports_found} port(s) found", 'success')
            
            self.results['scan_details']['nmap_completed'] = True
            self.update_progress(40, "Port scan completed")
            
        except subprocess.TimeoutExpired:
            self.add_log("Nmap scan timed out after 5 minutes", 'error')
        except Exception as e:
            self.add_log(f"Nmap scan error: {str(e)}", 'error')

    def run_nuclei_scan(self):
        if not self.nuclei_path:
            self.add_log("Nuclei not found, skipping vulnerability scan", 'warning')
            return
        
        try:
            self.add_log(f"Starting comprehensive Nuclei security posture scan on {self.target}...", 'info')
            self.update_progress(50, "Running full vulnerability detection suite...")
            
            # Comprehensive template categories for realistic security posture
            templates = [
                "cves",                  # Known CVEs
                "misconfiguration",      # Misconfigurations
                "exposures",             # Information exposures
                "takeovers",             # Subdomain takeovers
                "default-logins",        # Default credentials
                "technologies",          # Technology detection
                "ssl",                   # SSL/TLS issues
                "headers",               # Security header misconfigurations
                "files",                 # Sensitive file exposures
                "network",               # Network-level issues
                "cloud"                  # Cloud misconfigurations (AWS, Azure, GCP)
            ]
            
            # Store templates used for PDF report
            self.results['scan_details']['templates_used'] = templates
            
            # Build the command with production-ready settings
            cmd = [
                self.nuclei_path,
                "-u", self.target,
                "-t", ",".join(templates),
                "-severity", "critical,high,medium,low",  # Exclude 'info' for actionable results
                "-rate-limit", "100",     # Conservative rate limit (adjust for VPS resources)
                "-bulk-size", "25",       # Parallel template execution
                "-c", "25",               # Concurrent requests
                "-timeout", "10",         # 10 second timeout per request
                "-retries", "1",          # Single retry on failure
                "-stats",                 # Show statistics
                "-silent",                # Suppress banner
                "-json"                   # JSON output for parsing
            ]
            
            self.add_log(f"Template categories: {', '.join(templates)}", 'info')
            self.add_log("Severity filter: CRITICAL, HIGH, MEDIUM, LOW (info excluded)", 'info')
            self.add_log("Rate limit: 100 requests/second", 'info')
            
            # Extended timeout for comprehensive scan (15 minutes)
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
            
            vulns_found = 0
            severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
            
            for line in process.stdout.strip().split('\n'):
                if line:
                    try:
                        data = json.loads(line)
                        
                        # Extract vulnerability details
                        info = data.get('info', {})
                        severity = info.get('severity', 'LOW').upper()
                        vuln_name = info.get('name', 'Unknown Vulnerability')
                        description = info.get('description', 'No description available')
                        tags = info.get('tags', [])
                        matcher_name = data.get('matcher-name', '')
                        matched_at = data.get('matched-at', self.target)
                        
                        # Determine category from tags
                        category = 'Vulnerability'
                        if any(tag in tags for tag in ['cve', 'cves']):
                            category = 'CVE'
                        elif any(tag in tags for tag in ['config', 'misconfiguration']):
                            category = 'Misconfiguration'
                        elif any(tag in tags for tag in ['exposure', 'exposures']):
                            category = 'Information Exposure'
                        elif any(tag in tags for tag in ['takeover', 'takeovers']):
                            category = 'Takeover Risk'
                        elif any(tag in tags for tag in ['default-login', 'default-password']):
                            category = 'Default Credentials'
                        elif any(tag in tags for tag in ['ssl', 'tls']):
                            category = 'SSL/TLS'
                        elif any(tag in tags for tag in ['tech', 'technology']):
                            category = 'Technology Detection'
                        
                        # Enhanced logging
                        log_level = 'error' if severity in ['CRITICAL', 'HIGH'] else 'warning' if severity == 'MEDIUM' else 'info'
                        self.add_log(f"[{severity}] {vuln_name}", log_level)
                        
                        if matcher_name:
                            self.add_log(f"  -> Matcher: {matcher_name}", 'info')
                        if matched_at != self.target:
                            self.add_log(f"  -> Found at: {matched_at}", 'info')
                        
                        # Build detailed description
                        full_description = description
                        if matcher_name:
                            full_description += f" | Matched: {matcher_name}"
                        if matched_at != self.target:
                            full_description += f" | Location: {matched_at}"
                        
                        # Add to results
                        self.results['findings'].append({
                            'severity': severity,
                            'title': vuln_name,
                            'description': full_description,
                            'category': category,
                            'tags': tags,
                            'matched_at': matched_at
                        })
                        
                        # Update risk score
                        score_map = {'CRITICAL': 40, 'HIGH': 25, 'MEDIUM': 15, 'LOW': 5}
                        self.results['risk_score'] += score_map.get(severity, 0)
                        
                        vulns_found += 1
                        severity_counts[severity] = severity_counts.get(severity, 0) + 1
                        
                    except json.JSONDecodeError:
                        continue
                    except Exception as e:
                        self.add_log(f"Error parsing result: {str(e)}", 'warning')
                        continue
            
            # Update severity breakdown in scan details
            self.results['scan_details']['severity_breakdown'] = severity_counts
            
            # Summary logging
            if vulns_found == 0:
                self.add_log("[OK] No vulnerabilities detected - target appears secure", 'success')
            else:
                self.add_log("=" * 50, 'info')
                self.add_log(f"Nuclei scan completed - {vulns_found} finding(s)", 'success')
                for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                    count = severity_counts.get(sev, 0)
                    if count > 0:
                        self.add_log(f"  - {sev}: {count}", 'info')
                self.add_log("=" * 50, 'info')
            
            self.results['scan_details']['nuclei_completed'] = True
            self.update_progress(80, "Vulnerability scan completed")
            
        except subprocess.TimeoutExpired:
            self.add_log("[!]  Nuclei scan timed out after 15 minutes", 'error')
            self.add_log("Tip: For large targets, consider running scans in batches", 'warning')
        except Exception as e:
            self.add_log(f"Nuclei scan error: {str(e)}", 'error')
            import traceback
            self.add_log(traceback.format_exc(), 'error')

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
        
        # Determine overall risk level
        score = self.results['risk_score']
        if score >= 75:
            risk_level = "CRITICAL"
        elif score >= 45:
            risk_level = "HIGH"
        elif score >= 15:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        self.results['risk_level'] = risk_level
        
        self.add_log("=" * 50, 'info')
        self.add_log(f"Scan Summary:", 'info')
        self.add_log(f"Total Findings: {len(self.results['findings'])}", 'info')
        self.add_log(f"Risk Score: {self.results['risk_score']}/100", 'info')
        self.add_log(f"Risk Level: {risk_level}", 'info')
        self.add_log("=" * 50, 'info')
        self.add_log("Security scan completed successfully!", 'success')
        
        self.update_progress(85, "Scan completed, generating report...")
        
        return self.results