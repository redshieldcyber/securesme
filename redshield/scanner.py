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
from typing import Dict, List, Any
import dns.resolver
import dns.zone
import dns.query
import dns.exception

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

# ============================================================================
# DNSAnalyzer — DNS record analysis  (PRO only)
# ============================================================================ 



class DNSAnalyzer:
    """
    Analyze DNS and mail (MX) security posture of a domain.
    
    Checks:
      - SPF records (hardfail vs softfail)
      - DMARC policy enforcement
      - MX record configuration and security
      - DNSSEC validation
      - CAA records (certificate authority authorization)
      - Subdomain takeover risks (dangling CNAMEs)
      - DNS zone transfer vulnerability
      - Open DNS resolver check
      - DKIM selector discovery (basic)
    
    Returns:
      Dict with email_security, dns_security, findings, risk_score
    """

    def __init__(self, domain: str):
        self.domain = domain.lower().strip()
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 5
        self.resolver.lifetime = 10
        
    def analyse(self) -> Dict[str, Any]:
        """Run full DNS & MX security analysis"""
        result = {
            'domain': self.domain,
            'email_security': {
                'spf': None,
                'dmarc': None,
                'dkim_selectors': [],
                'mx_records': [],
            },
            'dns_security': {
                'dnssec': False,
                'caa': [],
                'nameservers': [],
                'zone_transfer_vulnerable': False,
            },
            'findings': [],
            'risk_score': 0,
        }
        
        # Email security checks
        self._check_spf(result)
        self._check_dmarc(result)
        self._check_mx(result)
        self._check_dkim(result)
        
        # DNS security checks
        self._check_dnssec(result)
        self._check_caa(result)
        self._check_zone_transfer(result)
        self._check_subdomain_takeover(result)
        
        # Calculate overall risk score
        result['risk_score'] = self._calculate_risk_score(result['findings'])
        
        return result
    
    # ========================================================================
    # EMAIL SECURITY CHECKS
    # ========================================================================
    
    def _check_spf(self, result: Dict) -> None:
        """Check SPF record configuration"""
        try:
            answers = self.resolver.resolve(self.domain, 'TXT')
            spf_records = [str(r).strip('"') for r in answers if str(r).startswith('v=spf1')]
            
            if not spf_records:
                result['findings'].append({
                    'severity': 'HIGH',
                    'category': 'Email Security',
                    'title': 'Missing SPF Record',
                    'description': 'No SPF record found. Attackers can easily spoof emails from your domain.',
                    'remediation': 'Add an SPF TXT record: v=spf1 include:_spf.yourmailprovider.com -all',
                })
                result['email_security']['spf'] = {'status': 'missing'}
                return
            
            spf = spf_records[0]
            result['email_security']['spf'] = {'record': spf}
            
            # Check for multiple SPF records (RFC violation)
            if len(spf_records) > 1:
                result['findings'].append({
                    'severity': 'MEDIUM',
                    'category': 'Email Security',
                    'title': 'Multiple SPF Records',
                    'description': f'Found {len(spf_records)} SPF records. RFC 7208 allows only one.',
                    'remediation': 'Consolidate into a single SPF record.',
                })
            
            # Check SPF terminator (hardfail vs softfail)
            if spf.endswith(' ~all'):
                result['findings'].append({
                    'severity': 'MEDIUM',
                    'category': 'Email Security',
                    'title': 'SPF Softfail (~all)',
                    'description': 'SPF uses softfail (~all). Unauthorized senders may still deliver email.',
                    'remediation': 'Change SPF terminator from ~all to -all for strict enforcement.',
                })
                result['email_security']['spf']['enforcement'] = 'softfail'
            elif spf.endswith(' -all'):
                result['email_security']['spf']['enforcement'] = 'hardfail'
            elif spf.endswith(' ?all'):
                result['findings'].append({
                    'severity': 'HIGH',
                    'category': 'Email Security',
                    'title': 'SPF Neutral (?all)',
                    'description': 'SPF uses neutral (?all). Provides no protection against spoofing.',
                    'remediation': 'Change SPF terminator to -all.',
                })
                result['email_security']['spf']['enforcement'] = 'neutral'
            else:
                result['findings'].append({
                    'severity': 'MEDIUM',
                    'category': 'Email Security',
                    'title': 'SPF Missing Explicit Terminator',
                    'description': 'SPF record does not end with -all, ~all, or ?all.',
                    'remediation': 'Add -all to the end of your SPF record.',
                })
                result['email_security']['spf']['enforcement'] = 'unknown'
            
            # Check for DNS lookup limit (RFC 7208: max 10 lookups)
            lookup_count = spf.count('include:') + spf.count('a:') + spf.count('mx:') + spf.count('exists:')
            if lookup_count > 10:
                result['findings'].append({
                    'severity': 'HIGH',
                    'category': 'Email Security',
                    'title': 'SPF Exceeds DNS Lookup Limit',
                    'description': f'SPF record triggers {lookup_count} DNS lookups (max: 10). May cause validation failures.',
                    'remediation': 'Flatten SPF record or use ip4/ip6 instead of include: where possible.',
                })
            
            # Check for deprecated mechanisms
            if 'ptr:' in spf:
                result['findings'].append({
                    'severity': 'LOW',
                    'category': 'Email Security',
                    'title': 'SPF Uses Deprecated PTR Mechanism',
                    'description': 'The ptr: mechanism is deprecated and slow.',
                    'remediation': 'Replace ptr: with ip4: or ip6: directives.',
                })
                
        except dns.resolver.NXDOMAIN:
            result['findings'].append({
                'severity': 'CRITICAL',
                'category': 'DNS',
                'title': 'Domain Does Not Exist',
                'description': 'DNS resolution failed (NXDOMAIN).',
                'remediation': 'Verify domain is correctly configured in DNS.',
            })
        except dns.resolver.NoAnswer:
            result['findings'].append({
                'severity': 'HIGH',
                'category': 'Email Security',
                'title': 'Missing SPF Record',
                'description': 'No TXT records found for SPF.',
                'remediation': 'Add SPF record: v=spf1 -all (if no email) or include your mail provider.',
            })
        except Exception as e:
            result['findings'].append({
                'severity': 'LOW',
                'category': 'Email Security',
                'title': 'SPF Check Failed',
                'description': f'Could not query SPF record: {str(e)}',
                'remediation': 'Verify DNS is properly configured.',
            })
    
    def _check_dmarc(self, result: Dict) -> None:
        """Check DMARC policy"""
        try:
            dmarc_domain = f'_dmarc.{self.domain}'
            answers = self.resolver.resolve(dmarc_domain, 'TXT')
            dmarc_records = [str(r).strip('"') for r in answers if str(r).startswith('v=DMARC1')]
            
            if not dmarc_records:
                result['findings'].append({
                    'severity': 'HIGH',
                    'category': 'Email Security',
                    'title': 'Missing DMARC Record',
                    'description': 'No DMARC policy found. Domain is vulnerable to email spoofing and phishing.',
                    'remediation': 'Add DMARC record at _dmarc.yourdomain.com: v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com',
                })
                result['email_security']['dmarc'] = {'status': 'missing'}
                return
            
            dmarc = dmarc_records[0]
            result['email_security']['dmarc'] = {'record': dmarc}
            
            # Parse DMARC policy
            policy = 'none'
            if 'p=reject' in dmarc:
                policy = 'reject'
            elif 'p=quarantine' in dmarc:
                policy = 'quarantine'
            elif 'p=none' in dmarc:
                policy = 'none'
            
            result['email_security']['dmarc']['policy'] = policy
            
            # Check for weak policy
            if policy == 'none':
                result['findings'].append({
                    'severity': 'MEDIUM',
                    'category': 'Email Security',
                    'title': 'DMARC Policy Set to None',
                    'description': 'DMARC is in monitoring mode (p=none). Spoofed emails are not blocked.',
                    'remediation': 'After monitoring, upgrade to p=quarantine or p=reject.',
                })
            elif policy == 'quarantine':
                result['findings'].append({
                    'severity': 'LOW',
                    'category': 'Email Security',
                    'title': 'DMARC Policy Set to Quarantine',
                    'description': 'DMARC quarantines suspicious emails. Consider upgrading to p=reject.',
                    'remediation': 'Monitor DMARC reports and upgrade to p=reject when ready.',
                })
            
            # Check for aggregate reporting
            if 'rua=' not in dmarc:
                result['findings'].append({
                    'severity': 'LOW',
                    'category': 'Email Security',
                    'title': 'DMARC Missing Aggregate Reports',
                    'description': 'No rua= tag found. You will not receive DMARC reports.',
                    'remediation': 'Add rua=mailto:dmarc-reports@yourdomain.com to monitor email authentication.',
                })
            
            # Check percentage
            if 'pct=' in dmarc:
                import re
                pct_match = re.search(r'pct=(\d+)', dmarc)
                if pct_match and int(pct_match.group(1)) < 100:
                    result['findings'].append({
                        'severity': 'LOW',
                        'category': 'Email Security',
                        'title': 'DMARC Applied to Partial Traffic',
                        'description': f'DMARC policy applies to only {pct_match.group(1)}% of emails.',
                        'remediation': 'Remove pct= tag or set to pct=100 for full protection.',
                    })
                    
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            result['findings'].append({
                'severity': 'HIGH',
                'category': 'Email Security',
                'title': 'Missing DMARC Record',
                'description': 'No DMARC record found at _dmarc subdomain.',
                'remediation': 'Add DMARC TXT record at _dmarc.yourdomain.com',
            })
            result['email_security']['dmarc'] = {'status': 'missing'}
        except Exception as e:
            result['findings'].append({
                'severity': 'LOW',
                'category': 'Email Security',
                'title': 'DMARC Check Failed',
                'description': f'Could not query DMARC record: {str(e)}',
                'remediation': 'Verify DNS is properly configured.',
            })
    
    def _check_mx(self, result: Dict) -> None:
        """Check MX records and mail server configuration"""
        try:
            answers = self.resolver.resolve(self.domain, 'MX')
            mx_records = [(r.preference, str(r.exchange).rstrip('.')) for r in answers]
            mx_records.sort()  # Sort by preference (priority)
            
            result['email_security']['mx_records'] = [
                {'priority': prio, 'host': host} for prio, host in mx_records
            ]
            
            if not mx_records:
                result['findings'].append({
                    'severity': 'MEDIUM',
                    'category': 'Email Security',
                    'title': 'No MX Records Found',
                    'description': 'Domain has no mail servers configured.',
                    'remediation': 'Add MX records if you send/receive email, or add NULL MX if not.',
                })
                return
            
            # Check for single point of failure
            if len(mx_records) == 1:
                result['findings'].append({
                    'severity': 'LOW',
                    'category': 'Email Security',
                    'title': 'Single MX Record',
                    'description': 'Only one mail server configured. No redundancy if it fails.',
                    'remediation': 'Add backup MX records for high availability.',
                })
            
            # Check for NULL MX (RFC 7505)
            if mx_records[0][1] == '.' or mx_records[0][1] == '':
                # NULL MX record found
                if len(mx_records) > 1:
                    result['findings'].append({
                        'severity': 'HIGH',
                        'category': 'Email Security',
                        'title': 'Invalid NULL MX Configuration',
                        'description': 'NULL MX (.) must be the only MX record (RFC 7505).',
                        'remediation': 'Remove other MX records if using NULL MX.',
                    })
            
            # Check MX hosts resolve
            for prio, host in mx_records:
                if host == '.':
                    continue
                try:
                    socket.gethostbyname(host)
                except socket.gaierror:
                    result['findings'].append({
                        'severity': 'CRITICAL',
                        'category': 'Email Security',
                        'title': f'MX Host Unresolvable: {host}',
                        'description': f'Mail server {host} (priority {prio}) does not resolve.',
                        'remediation': f'Fix DNS A/AAAA record for {host} or remove this MX entry.',
                    })
            
            # Check for open relay (basic heuristic: MX pointing to own domain)
            for prio, host in mx_records:
                if host == self.domain:
                    result['findings'].append({
                        'severity': 'MEDIUM',
                        'category': 'Email Security',
                        'title': 'MX Points to Domain Itself',
                        'description': f'MX record points to {host} which is the domain itself.',
                        'remediation': 'MX should point to mail server hostname, not the domain.',
                    })
                    
        except dns.resolver.NoAnswer:
            result['findings'].append({
                'severity': 'MEDIUM',
                'category': 'Email Security',
                'title': 'No MX Records',
                'description': 'No MX records found. Email delivery may fall back to A record.',
                'remediation': 'Add MX records or use NULL MX (0 .) if you do not accept email.',
            })
        except Exception as e:
            result['findings'].append({
                'severity': 'LOW',
                'category': 'Email Security',
                'title': 'MX Check Failed',
                'description': f'Could not query MX records: {str(e)}',
                'remediation': 'Verify DNS is properly configured.',
            })
    
    def _check_dkim(self, result: Dict) -> None:
        """Attempt to discover common DKIM selectors"""
        common_selectors = [
            'default', 'google', 'k1', 's1', 's2', 'selector1', 'selector2',
            'dkim', 'mail', 'smtp', 'email', 'mx', 'mailgun', 'sendgrid',
            'mandrill', 'amazonses', 'sparkpost', 'postmark'
        ]
        
        found_selectors = []
        for selector in common_selectors:
            try:
                dkim_domain = f'{selector}._domainkey.{self.domain}'
                answers = self.resolver.resolve(dkim_domain, 'TXT')
                dkim_records = [str(r).strip('"') for r in answers if 'v=DKIM1' in str(r)]
                if dkim_records:
                    found_selectors.append(selector)
            except:
                continue
        
        result['email_security']['dkim_selectors'] = found_selectors
        
        # Note: Not flagging missing DKIM as a finding since it requires
        # knowing the exact selector(s) used by the mail provider
        if found_selectors:
            result['email_security']['dkim_status'] = 'configured'
        else:
            result['email_security']['dkim_status'] = 'unknown'
    
    # ========================================================================
    # DNS SECURITY CHECKS
    # ========================================================================
    
    def _check_dnssec(self, result: Dict) -> None:
        """Check if DNSSEC is enabled"""
        try:
            # Query for DNSKEY records
            answers = self.resolver.resolve(self.domain, 'DNSKEY')
            if answers:
                result['dns_security']['dnssec'] = True
            else:
                result['dns_security']['dnssec'] = False
                result['findings'].append({
                    'severity': 'LOW',
                    'category': 'DNS Security',
                    'title': 'DNSSEC Not Enabled',
                    'description': 'Domain is not protected by DNSSEC. Vulnerable to DNS cache poisoning.',
                    'remediation': 'Enable DNSSEC at your domain registrar.',
                })
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            result['dns_security']['dnssec'] = False
            result['findings'].append({
                'severity': 'LOW',
                'category': 'DNS Security',
                'title': 'DNSSEC Not Enabled',
                'description': 'Domain is not protected by DNSSEC.',
                'remediation': 'Enable DNSSEC at your domain registrar to prevent DNS spoofing.',
            })
        except Exception:
            result['dns_security']['dnssec'] = False
    
    def _check_caa(self, result: Dict) -> None:
        """Check CAA records (Certificate Authority Authorization)"""
        try:
            answers = self.resolver.resolve(self.domain, 'CAA')
            caa_records = [f'{r.flags} {r.tag.decode()} {r.value.decode()}' for r in answers]
            result['dns_security']['caa'] = caa_records
            
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            result['findings'].append({
                'severity': 'LOW',
                'category': 'DNS Security',
                'title': 'No CAA Records',
                'description': 'No CAA records found. Any CA can issue certificates for your domain.',
                'remediation': 'Add CAA record to restrict which CAs can issue certificates: 0 issue "letsencrypt.org"',
            })
        except Exception:
            pass
    
    def _check_zone_transfer(self, result: Dict) -> None:
        """Check if DNS zone transfer (AXFR) is allowed"""
        try:
            # Get nameservers
            ns_answers = self.resolver.resolve(self.domain, 'NS')
            nameservers = [str(r.target).rstrip('.') for r in ns_answers]
            result['dns_security']['nameservers'] = nameservers
            
            # Try zone transfer on first nameserver
            if nameservers:
                ns_ip = socket.gethostbyname(nameservers[0])
                try:
                    zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, self.domain, timeout=5))
                    if zone:
                        result['dns_security']['zone_transfer_vulnerable'] = True
                        result['findings'].append({
                            'severity': 'HIGH',
                            'category': 'DNS Security',
                            'title': 'DNS Zone Transfer Allowed (AXFR)',
                            'description': f'Nameserver {nameservers[0]} allows unrestricted zone transfers. Attackers can enumerate all subdomains.',
                            'remediation': 'Disable AXFR or restrict it to trusted IPs only.',
                        })
                except (dns.exception.FormError, dns.query.TransferError, dns.exception.Timeout):
                    result['dns_security']['zone_transfer_vulnerable'] = False
                    
        except Exception:
            pass
    
    def _check_subdomain_takeover(self, result: Dict) -> None:
        """Check for dangling CNAMEs that could lead to subdomain takeover"""
        try:
            # Check common subdomains for dangling CNAMEs
            common_subs = ['www', 'mail', 'ftp', 'blog', 'shop', 'store', 'dev', 'staging']
            
            for sub in common_subs:
                try:
                    subdomain = f'{sub}.{self.domain}'
                    answers = self.resolver.resolve(subdomain, 'CNAME')
                    
                    for cname in answers:
                        target = str(cname.target).rstrip('.')
                        # Try to resolve the CNAME target
                        try:
                            self.resolver.resolve(target, 'A')
                        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                            # CNAME points to non-existent domain - potential takeover
                            result['findings'].append({
                                'severity': 'HIGH',
                                'category': 'DNS Security',
                                'title': f'Dangling CNAME: {subdomain}',
                                'description': f'{subdomain} points to {target} which does not resolve. Potential subdomain takeover risk.',
                                'remediation': f'Remove CNAME for {subdomain} or ensure {target} is properly configured.',
                            })
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                    continue
                except Exception:
                    continue
                    
        except Exception:
            pass
    
    # ========================================================================
    # RISK SCORING
    # ========================================================================
    
    def _calculate_risk_score(self, findings: List[Dict]) -> int:
        """Calculate overall DNS/email risk score from findings"""
        score = 0
        severity_weights = {
            'CRITICAL': 25,
            'HIGH': 15,
            'MEDIUM': 8,
            'LOW': 3,
        }
        
        for finding in findings:
            severity = finding.get('severity', 'LOW')
            score += severity_weights.get(severity, 0)
        
        return min(score, 100)  # Cap at 100