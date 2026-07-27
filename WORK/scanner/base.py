import time
from datetime import datetime
from urllib.parse import urlparse
import requests
from .modules import (
    ssl, headers, dns, whois, ports, technology,
    vulnerabilities, jwt, robots, compliance, risk
)
from .utils import safe_request

class CyberScanner:
    def __init__(self, simulation_mode=False):
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'CyberScan-Terminal/2.0'})
        self.simulation_mode = simulation_mode
        self.ssl = ssl.SSLModule(simulation_mode)
        self.headers = headers.HeadersModule(simulation_mode)
        self.dns = dns.DNSModule(simulation_mode)
        self.whois = whois.WhoisModule(simulation_mode)
        self.ports = ports.PortsModule(simulation_mode)
        self.technology = technology.TechnologyModule(simulation_mode)
        self.vulnerabilities = vulnerabilities.VulnerabilityModule(simulation_mode)
        self.jwt = jwt.JWTModule(simulation_mode)
        self.robots = robots.RobotsModule(simulation_mode)
        self.compliance = compliance.ComplianceModule(simulation_mode)
        self.risk = risk.RiskModule(simulation_mode)

    def full_scan(self, url):
        if self.simulation_mode:
            return self._simulate_scan(url)
        domain = urlparse(url).netloc
        results = {
            'timestamp': datetime.now().isoformat(),
            'url': url,
            'subdomains': self.enumerate_subdomains(domain),
            'technology': self.technology.detect(url),
            'waf': self.technology.detect_waf(url),
            'robots': self.robots.parse(url),
            'security_headers': self.headers.check(url),
            'ssl': self.ssl.check(url),
            'dns': self.dns.lookup(domain),
            'whois': self.whois.lookup(domain),
            'open_ports': self.ports.scan(domain),
            'sql_vulns': self.vulnerabilities.test_sql_injection(url),
            'xss_vulns': self.vulnerabilities.test_xss(url),
            'cmd_vulns': self.vulnerabilities.test_command_injection(url),
            'dirs': self.vulnerabilities.directory_fuzzing(url),
            'jwt': self.jwt.analyze(url),
            'headless': self.vulnerabilities.headless_scan(url),
        }
        vulns = []
        for key in ['sql_vulns', 'xss_vulns', 'cmd_vulns']:
            vulns.extend(results.get(key, []))
        results['vulnerabilities'] = vulns
        results['risk_score'] = self.risk.calculate(results)
        results['owasp_mapping'] = {v['type']: self.risk.owasp_mapping.get(v['type'], 'Other') for v in vulns}
        results['compliance'] = self.compliance.map(vulns)
        return results

    def quick_scan(self, url):
        return {
            'security_headers': self.headers.check(url),
            'ssl': self.ssl.check(url),
            'risk_score': self.risk.calculate({
                'security_headers': self.headers.check(url),
                'ssl': self.ssl.check(url)
            })
        }

    def enumerate_subdomains(self, domain):
        if self.simulation_mode:
            return ['demo1.'+domain, 'demo2.'+domain]
        try:
            resp = safe_request('GET', f'https://crt.sh/?q=%25.{domain}&output=json', timeout=10)
            data = resp.json()
            subs = set()
            for entry in data:
                name = entry.get('name_value', '')
                if name.endswith(domain):
                    subs.add(name)
            return list(subs)[:20]
        except:
            return []

    def _simulate_scan(self, url):
        return {
            'timestamp': datetime.now().isoformat(),
            'url': url,
            'subdomains': ['demo1.example.com', 'demo2.example.com'],
            'technology': {'Web Server': 'Nginx', 'CMS/Framework': 'WordPress'},
            'waf': 'Cloudflare',
            'robots': {'raw': 'User-agent: *\nDisallow: /admin', 'disallowed': ['Disallow: /admin']},
            'security_headers': {
                'Strict-Transport-Security': {'present': True, 'value': 'max-age=31536000'},
                'Content-Security-Policy': {'present': False, 'value': 'Missing'},
                'X-Frame-Options': {'present': True, 'value': 'SAMEORIGIN'},
                'X-Content-Type-Options': {'present': True, 'value': 'nosniff'},
                'Referrer-Policy': {'present': False, 'value': 'Missing'}
            },
            'ssl': {'valid': True, 'issuer': {'organizationName': "Let's Encrypt"}, 'expiry': '2025-01-01'},
            'dns': {'A': ['1.1.1.1'], 'MX': ['mail.example.com']},
            'whois': {'registrar': 'GoDaddy', 'creation_date': '2020-01-01', 'expiration_date': '2025-01-01'},
            'open_ports': {'open_ports': [80, 443], 'total_scanned': 10},
            'sql_vulns': [{'type': 'SQL Injection', 'payload': "' OR '1'='1", 'severity': 'High'}],
            'xss_vulns': [{'type': 'Reflected XSS', 'payload': '<script>alert(1)</script>', 'severity': 'High'}],
            'cmd_vulns': [],
            'dirs': ['admin', 'backup'],
            'jwt': {'error': 'No JWT found'},
            'headless': {'dom_xss': 'Simulated: possible DOM XSS'},
            'vulnerabilities': [{'type': 'SQL Injection', 'severity': 'High'}],
            'risk_score': 70,
            'owasp_mapping': {'SQL Injection': 'A03:2021 – Injection'},
            'compliance': {'GDPR': ['SQL Injection'], 'SOC2': []}
        }