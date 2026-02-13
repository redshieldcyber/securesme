#!/usr/bin/env python3
"""
RedShield Cyber — Scanner
Classes:
  RedShieldScanner  — nmap + nuclei (plan-aware template set)
  AssetDiscovery    — subfinder + httpx (pro only)
  SSLAnalyzer       — certificate + TLS grade (pro only)
"""

import subprocess
import json
import os
import shutil
import socket
import ssl
import tempfile
from datetime import datetime
from urllib.parse import urlparse

from validators import validate_scan_target, ValidationError


# ============================================================================
# RedShieldScanner — nmap + nuclei
# ============================================================================

class RedShieldScanner:
    def __init__(self, target, progress_callback=None,
                 template_categories=None, progress_offset=5):
        self.original_target   = target
        self.progress_callback = progress_callback
        self.template_cats     = template_categories or [
            'cves', 'misconfiguration', 'exposures', 'default-logins'
        ]
        self.progress_offset   = progress_offset   # where progress bar starts
        self.logs              = []

        try:
            validated_target = validate_scan_target(target)
            self.target = self._normalize_target(validated_target)
            self.domain = self._extract_domain(self.target)
        except ValidationError as e:
            raise ValueError(f"Security validation failed: {str(e)}")

        if not self.domain or self.domain.startswith('-'):
            raise ValueError("Invalid target format after validation")

        self.nmap_path   = os.getenv('NMAP_PATH',   shutil.which('nmap'))
        self.nuclei_path = os.getenv('NUCLEI_PATH', shutil.which('nuclei'))

        self.results = {
            'target':    self.original_target,
            'scan_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'findings':  [],
            'risk_score': 0,
            'logs':      [],
            'scan_details': {
                'nmap_completed':    False,
                'nuclei_completed':  False,
                'tools_found': {
                    'nmap':   self.nmap_path   is not None,
                    'nuclei': self.nuclei_path is not None,
                },
                'templates_used':     self.template_cats,
                'severity_breakdown': {'CRITICAL':0,'HIGH':0,'MEDIUM':0,'LOW':0},
            }
        }

    def add_log(self, message, level='info'):
        ts = datetime.now().strftime('%H:%M:%S')
        self.logs.append({'time': ts, 'message': message, 'level': level})
        self.results['logs'] = self.logs
        print(f"[{ts}] {message}")

    def update_progress(self, pct, status):
        if self.progress_callback:
            self.progress_callback(pct, status, self.logs)

    def _normalize_target(self, target):
        target = target.strip()
        if not target.startswith(('http://', 'https://')):
            return f'http://{target}'
        return target

    def _extract_domain(self, target):
        try:
            parsed = urlparse(target)
            return parsed.netloc or parsed.path.split('/')[0]
        except:
            return None

    def is_reachable(self):
        try:
            self.add_log(f"Checking reachability: {self.domain}", 'info')
            socket.gethostbyname(self.domain)
            self.add_log(f"Target is reachable", 'success')
            return True
        except Exception as e:
            self.add_log(f"Target unreachable: {e}", 'error')
            return False

    def run_nmap_scan(self):
        base = self.progress_offset
        if not self.nmap_path:
            self.add_log("nmap not found — skipping port scan", 'warning')
            return

        try:
            self.add_log(f"Starting nmap port scan on {self.domain}", 'info')
            self.update_progress(base + 5, f"Scanning ports on {self.domain}…")

            cmd = [self.nmap_path, '-sV', '--script=banner', self.domain]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

            ports_found = 0
            for line in proc.stdout.split('\n'):
                if '/tcp' in line and 'open' in line:
                    port = line.split()[0]
                    self.add_log(f"Open port: {port}", 'info')
                    self.results['findings'].append({
                        'severity':    'MEDIUM',
                        'title':       f"Open Port: {port}",
                        'description': f"Service details: {line.strip()}",
                        'category':    'Infrastructure',
                    })
                    self.results['risk_score'] += 10
                    self.results['scan_details']['severity_breakdown']['MEDIUM'] += 1
                    ports_found += 1

            self.add_log(f"nmap complete — {ports_found} port(s) found", 'success')
            self.results['scan_details']['nmap_completed'] = True
            self.update_progress(base + 18, "Port scan complete")

        except subprocess.TimeoutExpired:
            self.add_log("nmap timed out after 5 minutes", 'error')
        except Exception as e:
            self.add_log(f"nmap error: {e}", 'error')

    def run_nuclei_scan(self):
        base = self.progress_offset
        if not self.nuclei_path:
            self.add_log("nuclei not found — skipping vulnerability scan", 'warning')
            return

        try:
            self.add_log(f"Starting nuclei scan ({len(self.template_cats)} template categories)", 'info')
            self.update_progress(base + 22, "Running vulnerability detection…")

            self.results['scan_details']['templates_used'] = self.template_cats

            cmd = [
                self.nuclei_path,
                '-u',           self.target,
                '-t',           ','.join(self.template_cats),
                '-severity',    'critical,high,medium,low',
                '-rate-limit',  '100',
                '-bulk-size',   '25',
                '-c',           '25',
                '-timeout',     '10',
                '-retries',     '1',
                '-silent',
                '-json',
            ]

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)

            vulns_found = 0
            severity_counts = {'CRITICAL':0,'HIGH':0,'MEDIUM':0,'LOW':0}

            for line in proc.stdout.strip().split('\n'):
                if not line:
                    continue
                try:
                    data     = json.loads(line)
                    info     = data.get('info', {})
                    severity = info.get('severity', 'LOW').upper()
                    name     = info.get('name', 'Unknown Vulnerability')
                    desc     = info.get('description', 'No description available')
                    tags     = info.get('tags', [])
                    matched  = data.get('matched-at', self.target)
                    matcher  = data.get('matcher-name', '')

                    # Category from tags
                    cat = 'Vulnerability'
                    tag_map = {
                        ('cve','cves'):              'CVE',
                        ('config','misconfiguration'): 'Misconfiguration',
                        ('exposure','exposures'):    'Information Exposure',
                        ('takeover','takeovers'):    'Takeover Risk',
                        ('default-login','default-password'): 'Default Credentials',
                        ('ssl','tls'):               'SSL/TLS',
                        ('tech','technology'):       'Technology Detection',
                    }
                    for keys, label in tag_map.items():
                        if any(t in tags for t in keys):
                            cat = label
                            break

                    lvl = 'error' if severity in ('CRITICAL','HIGH') else 'warning' if severity == 'MEDIUM' else 'info'
                    self.add_log(f"[{severity}] {name}", lvl)

                    full_desc = desc
                    if matcher:  full_desc += f" | Matched: {matcher}"
                    if matched != self.target: full_desc += f" | Location: {matched}"

                    self.results['findings'].append({
                        'severity':   severity,
                        'title':      name,
                        'description': full_desc,
                        'category':   cat,
                        'tags':       tags,
                        'matched_at': matched,
                    })

                    score_map = {'CRITICAL':40,'HIGH':25,'MEDIUM':15,'LOW':5}
                    self.results['risk_score'] += score_map.get(severity, 0)
                    severity_counts[severity] = severity_counts.get(severity, 0) + 1
                    vulns_found += 1

                except (json.JSONDecodeError, Exception):
                    continue

            self.results['scan_details']['severity_breakdown'] = severity_counts
            self.results['scan_details']['nuclei_completed']   = True

            if vulns_found == 0:
                self.add_log("No vulnerabilities detected", 'success')
            else:
                self.add_log(f"nuclei complete — {vulns_found} finding(s)", 'success')

            self.update_progress(base + 48, "Vulnerability scan complete")

        except subprocess.TimeoutExpired:
            self.add_log("nuclei timed out after 15 minutes", 'error')
        except Exception as e:
            self.add_log(f"nuclei error: {e}", 'error')

    def run_full_scan(self):
        self.add_log("RedShield scan started", 'info')
        self.update_progress(self.progress_offset, "Verifying target…")

        if not self.is_reachable():
            return {"error": f"Target {self.domain} is unreachable", "status": "failed", "logs": self.logs}

        self.run_nmap_scan()
        self.run_nuclei_scan()

        self.results['risk_score'] = min(self.results['risk_score'], 100)
        score = self.results['risk_score']
        self.results['risk_level'] = (
            'CRITICAL' if score >= 75 else
            'HIGH'     if score >= 45 else
            'MEDIUM'   if score >= 15 else 'LOW'
        )

        self.add_log(f"Scan complete — score:{score} level:{self.results['risk_level']}", 'success')
        self.update_progress(self.progress_offset + 55, "Scan complete, generating report…")
        return self.results


# ============================================================================
# AssetDiscovery — subfinder + httpx  (PRO only)
# ============================================================================

class AssetDiscovery:
    """Run subfinder then httpx to enumerate + probe subdomains."""

    def __init__(self, domain: str):
        self.domain        = domain
        self.subfinder_bin = os.getenv('SUBFINDER_PATH', shutil.which('subfinder') or '/usr/local/bin/subfinder')
        self.httpx_bin     = os.getenv('HTTPX_PATH',     shutil.which('httpx')     or '/usr/local/bin/httpx')
        self.logs: list    = []

    def _log(self, msg, level='info'):
        ts = datetime.now().strftime('%H:%M:%S')
        self.logs.append({'time': ts, 'message': msg, 'level': level})
        print(f"[DISCOVERY][{ts}] {msg}")

    def run_subfinder(self) -> list:
        """Return list of subdomains (strings)."""
        subs = {self.domain}
        if not os.path.exists(self.subfinder_bin):
            self._log("subfinder not found — using root domain only", 'warning')
            return list(subs)

        try:
            self._log(f"subfinder: enumerating {self.domain}", 'info')
            proc = subprocess.run(
                [self.subfinder_bin, '-d', self.domain, '-silent', '-json', '-timeout', '30', '-t', '10'],
                capture_output=True, text=True, timeout=120
            )
            for line in proc.stdout.strip().split('\n'):
                if not line: continue
                try:
                    obj  = json.loads(line)
                    host = (obj.get('host') or '').strip().lower()
                    if host: subs.add(host)
                except json.JSONDecodeError:
                    host = line.strip().lower()
                    if host: subs.add(host)
            self._log(f"subfinder: {len(subs)} subdomains found", 'success')
        except subprocess.TimeoutExpired:
            self._log("subfinder timed out", 'warning')
        except Exception as e:
            self._log(f"subfinder error: {e}", 'warning')

        return list(subs)

    def run_httpx(self, subdomains: list) -> list:
        """Probe subdomains with httpx, return enriched asset list."""
        assets = []
        if not subdomains:
            return assets

        # Fallback: no httpx — just resolve IPs
        if not os.path.exists(self.httpx_bin):
            self._log("httpx not found — IP resolution only", 'warning')
            for sub in subdomains:
                ip = None
                try: ip = socket.gethostbyname(sub)
                except: pass
                assets.append({'subdomain': sub, 'ip': ip, 'status_code': None,
                                'title': None, 'tech_stack': []})
            return assets

        try:
            self._log(f"httpx: probing {len(subdomains)} host(s)", 'info')
            with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as tf:
                tf.write('\n'.join(subdomains))
                tmp_path = tf.name

            proc = subprocess.run(
                [
                    self.httpx_bin, '-l', tmp_path,
                    '-json', '-title', '-tech-detect', '-status-code', '-ip',
                    '-follow-redirects', '-timeout', '10', '-threads', '20', '-retries', '1',
                ],
                capture_output=True, text=True, timeout=180
            )
            os.unlink(tmp_path)

            seen = set()
            for line in proc.stdout.strip().split('\n'):
                if not line: continue
                try:
                    d   = json.loads(line)
                    sub = urlparse(d.get('url','') or '').hostname or ''
                    sub = sub.lower().strip()
                    if not sub or sub in seen: continue
                    seen.add(sub)

                    ip = d.get('host') or (d.get('a') or [None])[0]
                    tech_raw = d.get('tech') or d.get('technologies') or {}
                    if isinstance(tech_raw, dict):
                        tech_list = list(tech_raw.keys())[:20]
                    elif isinstance(tech_raw, list):
                        tech_list = [str(t) for t in tech_raw[:20]]
                    else:
                        tech_list = []

                    assets.append({
                        'subdomain':   sub,
                        'ip':          ip,
                        'status_code': d.get('status-code') or d.get('status_code'),
                        'title':       (d.get('title') or '').strip()[:120],
                        'tech_stack':  tech_list,
                    })
                except (json.JSONDecodeError, Exception):
                    continue

            # Add any subfinder-found hosts that httpx didn't see
            probed = {a['subdomain'] for a in assets}
            for sub in subdomains:
                if sub.lower() not in probed:
                    ip = None
                    try: ip = socket.gethostbyname(sub)
                    except: pass
                    assets.append({'subdomain': sub, 'ip': ip, 'status_code': None,
                                   'title': None, 'tech_stack': []})

            self._log(f"httpx: {len(assets)} hosts processed", 'success')

        except subprocess.TimeoutExpired:
            self._log("httpx timed out", 'warning')
        except Exception as e:
            self._log(f"httpx error: {e}", 'warning')

        return assets

    def run(self) -> dict:
        subdomains = self.run_subfinder()
        assets     = self.run_httpx(subdomains)
        return {'domain': self.domain, 'assets': assets, 'logs': self.logs}


# ============================================================================
# SSLAnalyzer — TLS certificate analysis  (PRO only)
# ============================================================================

class SSLAnalyzer:
    """
    Analyse the SSL/TLS certificate of a domain.
    Returns a dict with: valid, grade, issuer, expiry_days, sans, protocols, findings.
    """

    def __init__(self, domain: str, port: int = 443):
        self.domain = domain
        self.port   = port

    def analyse(self) -> dict:
        result = {
            'domain':       self.domain,
            'valid':        False,
            'grade':        'Unknown',
            'issuer':       None,
            'subject':      None,
            'expiry_date':  None,
            'expiry_days':  None,
            'sans':         [],
            'protocols':    [],
            'findings':     [],  # list of {severity, title, description}
        }

        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.create_connection((self.domain, self.port), timeout=10),
                                 server_hostname=self.domain) as sock:

                cert  = sock.getpeercert()
                proto = sock.version()

                result['valid']    = True
                result['protocols'] = [proto] if proto else []

                # Subject
                subject = dict(x[0] for x in cert.get('subject', []))
                result['subject'] = subject.get('commonName', self.domain)

                # Issuer
                issuer = dict(x[0] for x in cert.get('issuer', []))
                result['issuer'] = issuer.get('organizationName') or issuer.get('commonName', 'Unknown')

                # Expiry
                expire_str = cert.get('notAfter', '')
                if expire_str:
                    expire_dt          = datetime.strptime(expire_str, '%b %d %H:%M:%S %Y %Z')
                    delta              = expire_dt - datetime.utcnow()
                    result['expiry_date'] = expire_dt.strftime('%Y-%m-%d')
                    result['expiry_days'] = delta.days

                    if delta.days < 0:
                        result['findings'].append({
                            'severity':    'CRITICAL',
                            'title':       'SSL Certificate Expired',
                            'description': f"Certificate expired {abs(delta.days)} day(s) ago.",
                        })
                    elif delta.days <= 14:
                        result['findings'].append({
                            'severity':    'HIGH',
                            'title':       f"SSL Certificate Expiring in {delta.days} Days",
                            'description': "Renew the certificate immediately to avoid service disruption.",
                        })
                    elif delta.days <= 30:
                        result['findings'].append({
                            'severity':    'MEDIUM',
                            'title':       f"SSL Certificate Expiring in {delta.days} Days",
                            'description': "Plan certificate renewal within the next 30 days.",
                        })

                # SANs
                sans = []
                for typ, val in cert.get('subjectAltName', []):
                    if typ == 'DNS':
                        sans.append(val)
                result['sans'] = sans

                # Protocol grade
                grade_map = {'TLSv1.3':'A', 'TLSv1.2':'B', 'TLSv1.1':'C', 'TLSv1':'D', 'SSLv3':'F'}
                result['grade'] = grade_map.get(proto, 'B')

                if proto in ('TLSv1', 'TLSv1.1', 'SSLv3'):
                    result['findings'].append({
                        'severity':    'HIGH',
                        'title':       f"Deprecated Protocol in Use: {proto}",
                        'description': f"The server negotiated {proto}. Disable TLS 1.0 and 1.1; enforce TLS 1.2 minimum.",
                    })

        except ssl.SSLCertVerificationError as e:
            result['grade'] = 'F'
            result['findings'].append({
                'severity':    'CRITICAL',
                'title':       'SSL Certificate Verification Failed',
                'description': f"Certificate trust chain is invalid: {e}",
            })
        except ssl.SSLError as e:
            result['grade'] = 'F'
            result['findings'].append({
                'severity':    'HIGH',
                'title':       'SSL/TLS Handshake Failed',
                'description': str(e),
            })
        except (socket.timeout, ConnectionRefusedError, OSError):
            # Port 443 not open — not necessarily an error
            result['grade'] = 'N/A'

        except Exception as e:
            result['grade'] = 'Unknown'
            print(f"[SSLAnalyzer] Unexpected error: {e}")

        return result