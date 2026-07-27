"""
HTTP Security Headers Analysis Module
Enhanced with CSP analysis, HSTS validation, and recommendations
"""

import re
from urllib.parse import urlparse

class HeadersModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode
        self.session = None

    def check(self, url):
        """
        Comprehensive HTTP security headers analysis
        Returns: {
            'headers': dict of header checks,
            'missing_critical': list,
            'csp_analysis': dict,
            'hsts_analysis': dict,
            'recommendations': list,
            'grade': str,
        }
        """
        if self.simulation_mode:
            return self._simulate_headers()

        try:
            import requests
            session = requests.Session()
            session.headers.update({'User-Agent': 'CyberScan-Terminal/2.0'})
            resp = session.get(url, timeout=10)
            h = resp.headers
        except Exception as e:
            return {'error': str(e)}

        result = {
            'headers': {},
            'missing_critical': [],
            'csp_analysis': {},
            'hsts_analysis': {},
            'recommendations': [],
            'grade': 'B',
        }

        # Critical security headers
        critical_headers = {
            'Strict-Transport-Security': {
                'present': 'Strict-Transport-Security' in h,
                'value': h.get('Strict-Transport-Security', 'Missing'),
                'recommended': True,
            },
            'Content-Security-Policy': {
                'present': 'Content-Security-Policy' in h,
                'value': h.get('Content-Security-Policy', 'Missing'),
                'recommended': True,
            },
            'X-Frame-Options': {
                'present': 'X-Frame-Options' in h,
                'value': h.get('X-Frame-Options', 'Missing'),
                'recommended': True,
            },
            'X-Content-Type-Options': {
                'present': 'X-Content-Type-Options' in h,
                'value': h.get('X-Content-Type-Options', 'Missing'),
                'recommended': True,
            },
            'Referrer-Policy': {
                'present': 'Referrer-Policy' in h,
                'value': h.get('Referrer-Policy', 'Missing'),
                'recommended': True,
            },
            'Permissions-Policy': {
                'present': 'Permissions-Policy' in h,
                'value': h.get('Permissions-Policy', 'Missing'),
                'recommended': True,
            },
        }

        result['headers'] = critical_headers

        # Check for missing critical headers
        for name, data in critical_headers.items():
            if not data['present']:
                result['missing_critical'].append(name)
                result['recommendations'].append(f'Add {name} header to improve security posture')

        # HSTS analysis
        hsts_value = h.get('Strict-Transport-Security', '')
        if hsts_value:
            hsts_analysis = self._analyze_hsts(hsts_value)
            result['hsts_analysis'] = hsts_analysis
            if not hsts_analysis.get('valid', False):
                result['recommendations'].append(f'HSTS misconfiguration: {hsts_analysis.get("issue", "Unknown issue")}')
        else:
            result['recommendations'].append('Implement HSTS with a minimum max-age of 31536000 and include subdomains')

        # CSP analysis
        csp_value = h.get('Content-Security-Policy', '')
        if csp_value:
            csp_analysis = self._analyze_csp(csp_value)
            result['csp_analysis'] = csp_analysis
            if csp_analysis.get('warnings'):
                for warning in csp_analysis['warnings']:
                    result['recommendations'].append(f'CSP: {warning}')
        else:
            result['recommendations'].append('Implement Content-Security-Policy to prevent XSS and data injection attacks')

        # Server header exposure
        server = h.get('Server', '')
        if server:
            result['recommendations'].append(f'Server header exposes "{server}". Consider removing or obfuscating.')

        # X-Powered-By exposure
        x_powered = h.get('X-Powered-By', '')
        if x_powered:
            result['recommendations'].append(f'X-Powered-By exposes "{x_powered}". Consider removing.')

        # Calculate grade
        missing_count = len(result['missing_critical'])
        if missing_count == 0:
            result['grade'] = 'A+'
        elif missing_count <= 1:
            result['grade'] = 'A'
        elif missing_count <= 2:
            result['grade'] = 'B'
        elif missing_count <= 3:
            result['grade'] = 'C'
        else:
            result['grade'] = 'D'

        return result

    def _analyze_hsts(self, hsts_value):
        """Analyze HSTS header for security issues"""
        analysis = {
            'valid': True,
            'max_age': None,
            'include_subdomains': False,
            'preload': False,
            'issues': [],
        }

        # Parse max-age
        max_age_match = re.search(r'max-age=(\d+)', hsts_value, re.IGNORECASE)
        if max_age_match:
            max_age = int(max_age_match.group(1))
            analysis['max_age'] = max_age
            if max_age < 31536000:  # Less than 1 year
                analysis['issues'].append(f'max-age is {max_age} seconds (recommended: 31536000+)')
                analysis['valid'] = False
        else:
            analysis['issues'].append('Missing max-age directive')
            analysis['valid'] = False

        # Check includeSubDomains
        if 'includeSubDomains' in hsts_value or 'includeSubdomains' in hsts_value:
            analysis['include_subdomains'] = True

        # Check preload
        if 'preload' in hsts_value.lower():
            analysis['preload'] = True

        return analysis

    def _analyze_csp(self, csp_value):
        """Analyze CSP header for security issues"""
        analysis = {
            'valid': True,
            'directives': {},
            'warnings': [],
        }

        # Parse directives
        directives = re.split(r';\s*', csp_value)
        for directive in directives:
            if ' ' in directive:
                name, value = directive.split(' ', 1)
                analysis['directives'][name.lower()] = value

        # Check for unsafe-inline
        if 'unsafe-inline' in csp_value.lower():
            analysis['warnings'].append('Unsafe-inline detected. Consider using nonce or hash-based CSP.')
            analysis['valid'] = False

        # Check for unsafe-eval
        if 'unsafe-eval' in csp_value.lower():
            analysis['warnings'].append('Unsafe-eval detected. Consider removing eval() usage.')
            analysis['valid'] = False

        # Check default-src
        if "'none'" not in csp_value and "'self'" not in csp_value:
            analysis['warnings'].append('Consider using stricter default-src policy.')

        return analysis

    def _simulate_headers(self):
        """Simulated header analysis for demo mode"""
        return {
            'headers': {
                'Strict-Transport-Security': {'present': True, 'value': 'max-age=31536000; includeSubDomains'},
                'Content-Security-Policy': {'present': True, 'value': "default-src 'self'; script-src 'self'"},
                'X-Frame-Options': {'present': True, 'value': 'SAMEORIGIN'},
                'X-Content-Type-Options': {'present': True, 'value': 'nosniff'},
                'Referrer-Policy': {'present': True, 'value': 'strict-origin-when-cross-origin'},
                'Permissions-Policy': {'present': False, 'value': 'Missing'},
            },
            'missing_critical': ['Permissions-Policy'],
            'csp_analysis': {'valid': True, 'directives': {"default-src": "'self'", "script-src": "'self'"}, 'warnings': []},
            'hsts_analysis': {'valid': True, 'max_age': 31536000, 'include_subdomains': True, 'preload': False, 'issues': []},
            'recommendations': ['Add Permissions-Policy header to restrict browser features'],
            'grade': 'A',
        }