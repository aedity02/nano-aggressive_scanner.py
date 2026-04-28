#!/usr/bin/env python3
"""
AGGRESSIVE WEB SECURITY SCANNER - Single Script
For authorized testing ONLY on websites you OWN
GitHub: https://github.com/yourusername/aggressive-scanner

Usage: python aggressive_scanner.py
"""

import requests
import re
import time
import sys
import json
from urllib.parse import urljoin, urlparse, parse_qs, urlencode
from html.parser import HTMLParser
from datetime import datetime
from collections import defaultdict

# ======================== CONFIG ========================
VERSION = "2.0"
TIMEOUT = 8
MAX_CRAWL_DEPTH = 3
MAX_PAGES = 30
USER_AGENT = "Mozilla/5.0 (Security-Scanner; Ethical) AppleWebKit/537.36"

# ======================== SCANNER CLASS ========================
class AggressiveScanner:
    def __init__(self, target):
        self.target = target.rstrip('/')
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': USER_AGENT})
        self.findings = []
        self.visited_urls = set()
        self.forms = []
        self.js_files = []
        self.api_endpoints = set()
        
        # XSS Payloads (15 variants)
        self.xss_payloads = [
            '<script>alert("XSS")</script>',
            '"><script>alert(1)</script>',
            '<svg onload=alert(1)>',
            '<img src=x onerror=alert(1)>',
            '<body onload=alert(1)>',
            '<input onfocus=alert(1) autofocus>',
            '<iframe src="javascript:alert(1)">',
            '" onmouseover="alert(1)"',
            '"><img src=x onerror=alert(1)>',
            'javascript:alert(1)',
            '&#x3C;script&#x3E;alert(1)&#x3C;/script&#x3E;',
            '<scr<script>ipt>alert(1)</scr<script>ipt>',
            '"><svg/onload=alert(1)>',
            '${alert(1)}',
            '{{7*7}}'
        ]
        
        # SQLi Payloads
        self.sqli_payloads = [
            "'",
            '"',
            "' OR '1'='1",
            "' OR 1=1--",
            "1' AND '1'='1",
            "' UNION SELECT NULL--",
            "' OR SLEEP(3)--",
            "' AND SLEEP(3) AND '1'='1"
        ]
        
        self.sql_errors = [
            "SQL syntax", "mysql_fetch", "ORA-", "PostgreSQL", 
            "SQLite", "DB Error", "unclosed quotation"
        ]
        
        # Path Traversal
        self.path_traversal = [
            '../../../etc/passwd',
            '..\\..\\..\\windows\\win.ini',
            '%2e%2e%2f%2e%2e%2fetc/passwd',
            '....//....//etc/passwd'
        ]
        
        # LFI Payloads
        self.lfi_payloads = [
            '../../../../etc/passwd',
            '../../../../config.php',
            'php://filter/convert.base64-encode/resource=index.php'
        ]
        
        # Sensitive Files to Check
        self.sensitive_files = [
            '.env', 'config.json', 'package.json', 'robots.txt',
            '.git/config', 'wp-config.php', 'config.js', 'appsettings.json',
            'credentials.txt', 'secrets.yml', 'id_rsa', 'composer.json'
        ]
        
        self.admin_paths = [
            'admin', 'administrator', 'wp-admin', 'dashboard', 'cpanel',
            'backend', 'admincp', 'controlpanel', 'login', 'admin.php'
        ]
        
        # Security Headers
        self.security_headers = {
            'X-Frame-Options': 'clickjacking',
            'X-Content-Type-Options': 'MIME sniffing',
            'X-XSS-Protection': 'XSS filter',
            'Strict-Transport-Security': 'HSTS',
            'Content-Security-Policy': 'CSP',
            'Referrer-Policy': 'referrer leak'
        }
        
        # Sensitive info patterns
        self.sensitive_patterns = [
            (r'api[_-]?key["\']?\s*[:=]\s*["\'][A-Za-z0-9_\-]{16,}', 'API Key'),
            (r'secret["\']?\s*[:=]\s*["\'][^"\']+', 'Secret'),
            (r'password["\']?\s*[:=]\s*["\'][^"\']+', 'Password'),
            (r'token["\']?\s*[:=]\s*["\'][a-zA-Z0-9\-_]+', 'Token'),
            (r'AWS[A-Z0-9]{16,}', 'AWS Key'),
            (r'-----BEGIN PRIVATE KEY-----', 'Private Key')
        ]

    # ======================== HELPERS ========================
    def fetch(self, url, params=None, method='GET'):
        try:
            if method == 'GET':
                resp = self.session.get(url, params=params, timeout=TIMEOUT)
                return resp
            return None
        except:
            return None

    def safe_join(self, base, path):
        try:
            return urljoin(base, path)
        except:
            return None

    def add_finding(self, vuln_type, url, severity, detail=''):
        finding = {
            'type': vuln_type,
            'url': url,
            'severity': severity,
            'detail': detail
        }
        self.findings.append(finding)
        
        icons = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🔵'}
        icon = icons.get(severity, '⚪')
        print(f"  {icon} [{severity}] {vuln_type}")
        if detail:
            print(f"      {detail[:100]}")
        print()

    # ======================== CRAWLER ========================
    def extract_links(self, html, base):
        links = set()
        for href in re.findall(r'href=["\'](.*?)["\']', html):
            if href.startswith('#') or href.startswith('mailto:'):
                continue
            full = self.safe_join(base, href)
            if full and self.target in full and full not in self.visited_urls:
                if not any(full.endswith(ext) for ext in ['.css', '.png', '.jpg', '.gif', '.ico']):
                    links.add(full)
        return links[:15]  # Limit per page

    def extract_js(self, html, base):
        for src in re.findall(r'src=["\'](.*?\.js.*?)["\']', html):
            full = self.safe_join(base, src)
            if full and full not in self.js_files:
                self.js_files.append(full)

    def extract_forms(self, html, base):
        forms = []
        form_pattern = r'<form[^>]*action=["\']([^"\']*)["\'][^>]*>'
        for match in re.finditer(form_pattern, html, re.I):
            action = match.group(1) if match.group(1) else base
            action_url = self.safe_join(base, action)
            if action_url:
                forms.append({'action': action_url, 'method': 'GET'})
        return forms

    def crawl(self, start_url, depth=0):
        if depth > MAX_CRAWL_DEPTH or len(self.visited_urls) >= MAX_PAGES:
            return
        if start_url in self.visited_urls:
            return
        
        self.visited_urls.add(start_url)
        print(f"[*] Crawling: {start_url[:80]} (depth {depth})")
        
        resp = self.fetch(start_url)
        if not resp or resp.status_code != 200:
            return
        
        html = resp.text
        content_type = resp.headers.get('Content-Type', '')
        
        if 'text/html' in content_type:
            # Extract elements
            self.extract_js(html, start_url)
            forms = self.extract_forms(html, start_url)
            self.forms.extend(forms)
            
            # Crawl links
            links = self.extract_links(html, start_url)
            for link in links:
                self.crawl(link, depth + 1)

    # ======================== VULNERABILITY TESTS ========================
    def test_xss(self, url):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        if not params:
            for payload in self.xss_payloads[:2]:
                test_url = url + "?test=" + payload
                resp = self.fetch(test_url)
                if resp and payload in resp.text:
                    self.add_finding('XSS Reflected', test_url, 'HIGH', f'Payload: {payload[:50]}')
                    return
        else:
            for param in params.keys():
                for payload in self.xss_payloads[:2]:
                    new_qs = urlencode({**params, param: payload}, doseq=True)
                    test_url = parsed._replace(query=new_qs).geturl()
                    resp = self.fetch(test_url)
                    if resp and payload in resp.text:
                        self.add_finding('XSS Reflected', test_url, 'HIGH', f'Parameter: {param}')
                        return

    def test_sqli(self, url):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        if not params:
            return
        
        for param in params.keys():
            for payload in self.sqli_payloads[:4]:
                new_qs = urlencode({**params, param: payload}, doseq=True)
                test_url = parsed._replace(query=new_qs).geturl()
                resp = self.fetch(test_url)
                if resp:
                    for error in self.sql_errors:
                        if error.lower() in resp.text.lower():
                            self.add_finding('SQL Injection', test_url, 'CRITICAL', f'Parameter: {param}')
                            return

    def test_path_traversal(self, url):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        if not params:
            return
        
        for param in params.keys():
            for payload in self.path_traversal:
                new_qs = urlencode({**params, param: payload}, doseq=True)
                test_url = parsed._replace(query=new_qs).geturl()
                resp = self.fetch(test_url)
                if resp and ('root:' in resp.text or 'Windows Registry' in resp.text):
                    self.add_finding('Path Traversal', test_url, 'HIGH', f'Parameter: {param}')
                    return

    def test_sensitive_files(self):
        for fname in self.sensitive_files:
            url = self.safe_join(self.target, fname)
            resp = self.fetch(url)
            if resp and resp.status_code == 200:
                self.add_finding('Exposed Sensitive File', url, 'HIGH', f'File: {fname}')
                # Check file content for secrets
                self.test_sensitive_info(resp.text, url)

    def test_admin_panels(self):
        for path in self.admin_paths:
            url = self.safe_join(self.target, path)
            resp = self.fetch(url)
            if resp and resp.status_code == 200:
                self.add_finding('Exposed Admin Panel', url, 'HIGH', f'Path: {path}')

    def test_sensitive_info(self, html, url):
        for pattern, name in self.sensitive_patterns:
            matches = re.findall(pattern, html, re.IGNORECASE)
            if matches:
                self.add_finding('Sensitive Info Leak', url, 'CRITICAL', f'{name}: {matches[0][:50]}')

    def test_security_headers(self):
        resp = self.fetch(self.target)
        if not resp:
            return
        
        for header, desc in self.security_headers.items():
            if header not in resp.headers:
                self.add_finding('Missing Security Header', self.target, 'MEDIUM', f'{header} ({desc})')

    def test_js_security(self):
        for js in self.js_files[:5]:
            resp = self.fetch(js)
            if not resp:
                continue
            content = resp.text
            if 'eval(' in content:
                self.add_finding('Dangerous eval()', js, 'MEDIUM', 'Code injection risk')
            if 'innerHTML' in content:
                self.add_finding('innerHTML Usage', js, 'LOW', 'Potential XSS sink')
            # Check for secrets in JS
            for pattern, name in self.sensitive_patterns:
                matches = re.findall(pattern, content, re.IGNORECASE)
                if matches:
                    self.add_finding('Secret in JS', js, 'CRITICAL', f'{name} exposed in JS: {matches[0][:50]}')

    # ======================== MAIN SCAN ========================
    def run_scan(self):
        print(f"\n{'#'*70}")
        print(f"AGGRESSIVE SECURITY SCANNER v{VERSION}")
        print(f"Target: {self.target}")
        print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'#'*70}\n")
        
        # Phase 1: Crawl
        print("[Phase 1] Crawling website...")
        self.crawl(self.target)
        print(f"  [+] Crawled {len(self.visited_urls)} pages")
        print(f"  [+] Found {len(self.forms)} forms")
        print(f"  [+] Found {len(self.js_files)} JS files\n")
        
        # Phase 2: XSS Tests
        print("[Phase 2] Testing for XSS vulnerabilities...")
        for url in list(self.visited_urls)[:20]:
            self.test_xss(url)
        
        # Phase 3: SQL Injection
        print("\n[Phase 3] Testing for SQL injection...")
        for url in list(self.visited_urls)[:15]:
            self.test_sqli(url)
        
        # Phase 4: Path Traversal
        print("\n[Phase 4] Testing path traversal...")
        for url in list(self.visited_urls)[:15]:
            self.test_path_traversal(url)
        
        # Phase 5: Sensitive Files
        print("\n[Phase 5] Scanning for sensitive files...")
        self.test_sensitive_files()
        
        # Phase 6: Admin Panels
        print("\n[Phase 6] Scanning for admin panels...")
        self.test_admin_panels()
        
        # Phase 7: JavaScript Analysis
        print("\n[Phase 7] Analyzing JavaScript files...")
        self.test_js_security()
        
        # Phase 8: Security Headers
        print("\n[Phase 8] Checking security headers...")
        self.test_security_headers()
        
        # Generate Report
        self.generate_report()
    
    def generate_report(self):
        print(f"\n{'='*70}")
        print("FINAL SECURITY REPORT")
        print(f"{'='*70}")
        
        if not self.findings:
            print("\n  ✅ NO VULNERABILITIES FOUND!")
            print("     Your site appears to be secure.\n")
        else:
            by_severity = defaultdict(list)
            for f in self.findings:
                by_severity[f['severity']].append(f)
            
            for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                if by_severity[sev]:
                    count = len(by_severity[sev])
                    icon = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🔵'}[sev]
                    print(f"\n{icon} {sev} ({count}):")
                    for f in by_severity[sev][:10]:  # Show first 10
                        print(f"     • {f['type']}")
                        print(f"       {f['url'][:70]}")
                        if f['detail']:
                            print(f"       {f['detail'][:60]}")
                    if count > 10:
                        print(f"     ... and {count - 10} more")
        
        print(f"\n{'='*70}")
        print("SCAN STATISTICS")
        print(f"{'='*70}")
        print(f"  Pages crawled:    {len(self.visited_urls)}")
        print(f"  Forms tested:     {len(self.forms)}")
        print(f"  JS files analyzed: {len(self.js_files[:5])}")
        print(f"  Total findings:   {len(self.findings)}")
        print(f"  Completed:        {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        # Priority Actions
        critical = len([f for f in self.findings if f['severity'] == 'CRITICAL'])
        high = len([f for f in self.findings if f['severity'] == 'HIGH'])
        
        print(f"\n{'='*70}")
        print("PRIORITY ACTIONS")
        print(f"{'='*70}")
        if critical > 0:
            print(f"  🔴 FIX {critical} CRITICAL issue(s) IMMEDIATELY")
        if high > 0:
            print(f"  🟠 Fix {high} HIGH severity issue(s) today")
        if critical == 0 and high == 0:
            print("  ✅ No critical or high severity issues!")
        
        print("\n[✓] Scan complete. Run again after fixing issues.\n")

# ======================== MAIN ========================
def main():
    print("""
╔══════════════════════════════════════════════════════════════════╗
║         AGGRESSIVE WEB SECURITY SCANNER - AUTHORIZED USE        ║
║                                                                  ║
║  ⚠️  ONLY use on websites you OWN or have WRITTEN PERMISSION    ║
  |||||||||×DESIGNED BY AE SINGH
║                                                                  ║
║  Tests: XSS, SQLi, Path Traversal, Admin Panels,                ║
║          Sensitive Files, Security Headers, JS Analysis         ║
╚══════════════════════════════════════════════════════════════════╝
    """)
    
    # Get target URL
    print("Enter the website URL to scan (e.g., https://example.com)")
    target = input("URL: ").strip()
    
    if not target:
        print("Error: No URL entered.")
        sys.exit(1)
    
    if not target.startswith('http'):
        target = 'https://' + target
    
    # Legal confirmation
    print(f"\n⚠️  LEGAL WARNING: You are about to scan {target}")
    print("This is ONLY legal if you own this website or have written permission.")
    confirm = input("Type 'YES' to confirm you have authorization: ")
    
    if confirm.upper() != "YES":
        print("Exiting. Unauthorized scanning is illegal.")
        sys.exit(0)
    
    # Run scan
    scanner = AggressiveScanner(target)
    scanner.run_scan()

if __name__ == "__main__":
    main()