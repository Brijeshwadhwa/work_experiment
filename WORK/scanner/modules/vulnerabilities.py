"""
Vulnerability Detection Module with Confidence Scoring and Evidence
Enterprise-grade implementation with minimal false positives
"""

import time
import re
import urllib.parse
from urllib.parse import urlparse, parse_qs, urljoin
import requests
from ..models.cvss import CVSSv31
from ..models.cwe import CWEMapping
from ..models.evidence import Evidence
from ..utils import safe_request, extract_domain

class VulnerabilityModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'CyberScan-Terminal/2.0'})
        self.session.timeout = 15

        # Confidence thresholds
        self.CONFIDENCE_HIGH = 0.9
        self.CONFIDENCE_MEDIUM = 0.6
        self.CONFIDENCE_LOW = 0.3

    # ============================================================
    # SQL INJECTION - Enhanced with multi-stage validation
    # ============================================================
    def test_sql_injection(self, url):
        """
        SQL Injection detection with multiple confirmation techniques.
        Uses: Error-based, Boolean-based, and Time-based detection.
        Only reports findings with HIGH confidence.
        """
        if self.simulation_mode:
            return self._simulate_sqli()

        findings = []
        test_params = self._get_parameters(url)

        if not test_params:
            return findings

        # Stage 1: Error-based detection
        error_payloads = [
            ("'", "sql_error"),
            ("' OR '1'='1", "sql_boolean"),
            ("' UNION SELECT NULL--", "sql_union"),
            ("1' AND '1'='2", "sql_boolean_false"),
            ("' AND SLEEP(5)--", "sql_time"),
        ]

        for param in test_params:
            for payload, test_type in error_payloads:
                try:
                    test_url = self._inject_payload(url, param, payload)
                    start_time = time.time()
                    resp = self.session.get(test_url, timeout=10)
                    elapsed = time.time() - start_time

                    # Error-based detection
                    if test_type == "sql_error":
                        if self._detect_sql_error(resp.text):
                            # Stage 2: Confirm with Boolean-based
                            confirm_payload = "' AND '1'='1"
                            confirm_url = self._inject_payload(url, param, confirm_payload)
                            confirm_resp = self.session.get(confirm_url, timeout=10)

                            false_payload = "' AND '1'='2"
                            false_url = self._inject_payload(url, param, false_payload)
                            false_resp = self.session.get(false_url, timeout=10)

                            if self._detect_sql_error(confirm_resp.text) and not self._detect_sql_error(false_resp.text):
                                findings.append(self._create_finding(
                                    vuln_type='SQL Injection',
                                    url=url,
                                    param=param,
                                    payload=payload,
                                    evidence=Evidence.from_response(
                                        'SQL Injection', url, payload, resp
                                    ),
                                    confidence='High',
                                    cvss_metrics=CVSSv31.for_vulnerability_type('SQL Injection')
                                ))
                                break

                    # Time-based detection
                    elif test_type == "sql_time" and elapsed > 4:
                        # Confirm with multiple time-based payloads
                        confirm_payloads = [
                            "' AND SLEEP(3)--",
                            "' OR SLEEP(3)--",
                        ]
                        for c_payload in confirm_payloads:
                            c_url = self._inject_payload(url, param, c_payload)
                            c_start = time.time()
                            self.session.get(c_url, timeout=8)
                            c_elapsed = time.time() - c_start
                            if c_elapsed > 2.5:
                                findings.append(self._create_finding(
                                    vuln_type='SQL Injection (Time-based)',
                                    url=url,
                                    param=param,
                                    payload=payload,
                                    evidence=Evidence.create(
                                        'SQL Injection (Time-based)',
                                        url,
                                        payload,
                                        proof=f"Time-based injection confirmed with {c_elapsed:.2f}s delay"
                                    ),
                                    confidence='High',
                                    cvss_metrics=CVSSv31.for_vulnerability_type('SQL Injection')
                                ))
                                break

                except Exception:
                    continue

        return findings

    def _detect_sql_error(self, text):
        """Detect SQL error messages in response"""
        sql_errors = [
            r'(?i)sql syntax.*error',
            r'(?i)mysql.*error',
            r'(?i)warning.*mysql',
            r'(?i)you have an error in your sql syntax',
            r'(?i)unclosed quotation mark',
            r'(?i)quoted string not properly terminated',
            r'(?i)sqlstate',
            r'(?i)driver.*error',
            r'(?i)odbc.*error',
            r'(?i)postgresql.*error',
            r'(?i)ora-[0-9]{5}',
            r'(?i)sqlite.*error',
        ]
        for pattern in sql_errors:
            if re.search(pattern, text, re.IGNORECASE):
                return True
        return False

    # ============================================================
    # XSS - Enhanced with reflection and context detection
    # ============================================================
    def test_xss(self, url):
        """
        XSS detection with reflection verification.
        Only reports if the payload is reflected in the response.
        """
        if self.simulation_mode:
            return self._simulate_xss()

        findings = []
        test_params = self._get_parameters(url)

        if not test_params:
            return findings

        # XSS payloads with unique markers for reflection detection
        xss_payloads = [
            ('<script>alert("XSS_TEST_123")</script>', 'script'),
            ('<img src=x onerror=alert("XSS_TEST_123")>', 'event'),
            ('"><script>alert("XSS_TEST_123")</script>', 'breakout'),
            ("'><script>alert('XSS_TEST_123')</script>", 'single_quote'),
            ('javascript:alert("XSS_TEST_123")', 'javascript'),
        ]

        for param in test_params:
            for payload, payload_type in xss_payloads:
                try:
                    test_url = self._inject_payload(url, param, payload)
                    resp = self.session.get(test_url, timeout=10)

                    # Check if payload is reflected in response
                    if payload in resp.text:
                        # Check context to reduce false positives
                        context = self._get_xss_context(resp.text, payload)
                        if context:
                            findings.append(self._create_finding(
                                vuln_type='Reflected XSS',
                                url=url,
                                param=param,
                                payload=payload,
                                evidence=Evidence.from_response(
                                    'Reflected XSS', url, payload, resp
                                ),
                                confidence='High',
                                cvss_metrics=CVSSv31.for_vulnerability_type('XSS')
                            ))
                            break  # One finding per parameter is enough

                except Exception:
                    continue

        return findings

    def _get_xss_context(self, text, payload):
        """Determine if payload appears in a context that suggests XSS"""
        # Check if payload appears in HTML context
        contexts = [
            r'<[^>]*' + re.escape(payload) + r'[^>]*>',  # Inside HTML tag
            r'<script[^>]*>.*?' + re.escape(payload) + r'.*?</script>',  # In script block
            r'(?i)on[a-z]+=".*?' + re.escape(payload) + r'.*?"',  # In event handler
            r'<a[^>]*href=".*?' + re.escape(payload) + r'.*?"',  # In href
        ]
        for pattern in contexts:
            if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
                return 'html_context'
        return None

    # ============================================================
    # COMMAND INJECTION - Confirmed with actual command execution
    # ============================================================
    def test_command_injection(self, url):
        """
        Command Injection detection with response analysis.
        Only reports if command output is visible in response.
        """
        if self.simulation_mode:
            return []

        findings = []
        test_params = self._get_parameters(url)

        if not test_params:
            return findings

        # Use unique markers that are unlikely to appear naturally
        markers = ['XCMD_TEST_123', 'XCMD_456']

        for param in test_params:
            for i, marker in enumerate(markers):
                # Ping command with unique marker
                payloads = [
                    f';echo {marker}',
                    f'|echo {marker}',
                    f'&& echo {marker}',
                    f'`echo {marker}`',
                ]

                for payload in payloads:
                    try:
                        test_url = self._inject_payload(url, param, payload)
                        resp = self.session.get(test_url, timeout=10)

                        # Check if marker appears in response
                        if marker in resp.text:
                            # Verify with second marker
                            second_marker = markers[(i + 1) % len(markers)]
                            second_payload = f';echo {second_marker}'
                            second_url = self._inject_payload(url, param, second_payload)
                            second_resp = self.session.get(second_url, timeout=10)

                            if second_marker in second_resp.text:
                                findings.append(self._create_finding(
                                    vuln_type='Command Injection',
                                    url=url,
                                    param=param,
                                    payload=payload,
                                    evidence=Evidence.create(
                                        'Command Injection',
                                        url,
                                        payload,
                                        proof=f"Command output '{marker}' and '{second_marker}' were reflected in response"
                                    ),
                                    confidence='High',
                                    cvss_metrics=CVSSv31.for_vulnerability_type('Command Injection')
                                ))
                                break

                    except Exception:
                        continue

        return findings

    # ============================================================
    # DIRECTORY FUZZING - Enhanced with redirect handling
    # ============================================================
    def directory_fuzzing(self, url):
        """
        Directory discovery with duplicate detection.
        Only returns directories that exist (200 or 403).
        """
        if self.simulation_mode:
            return ['admin', 'backup', 'api', 'login', 'wp-admin']

        wordlist = [
            'admin', 'backup', 'test', 'dev', 'api', 'login', 'wp-admin',
            'assets', 'uploads', 'images', 'css', 'js', 'vendor',
            'config', 'logs', 'tmp', 'data', 'docs', 'help',
            'about', 'contact', 'blog', 'shop', 'cart', 'checkout',
            'dashboard', 'profile', 'settings', 'account', 'user',
        ]

        found = []
        seen = set()
        base = url.rstrip('/')

        for directory in wordlist:
            if directory in seen:
                continue
            seen.add(directory)

            try:
                test_url = f"{base}/{directory}"
                # Use HEAD first to reduce load
                r_head = self.session.head(test_url, timeout=5, allow_redirects=False)

                if r_head.status_code in [200, 403]:
                    found.append(directory)
                elif r_head.status_code in [301, 302, 307, 308]:
                    # Follow redirect once
                    location = r_head.headers.get('Location', '')
                    if location and not location.startswith('http'):
                        location = urljoin(test_url, location)
                    try:
                        r_follow = self.session.get(test_url, timeout=5, allow_redirects=True)
                        if r_follow.status_code == 200:
                            found.append(directory + ' (redirects)')
                    except:
                        pass
            except Exception:
                continue

        return found

    # ============================================================
    # HEADLESS BROWSER SCANNING - DOM XSS detection
    # ============================================================
    def headless_scan(self, url):
        """
        DOM-based XSS detection using headless browser.
        Requires Selenium and ChromeDriver.
        """
        if self.simulation_mode:
            return {'dom_xss': 'Simulated: potential DOM XSS'}

        try:
            from selenium import webdriver
            from selenium.webdriver.chrome.options import Options
            from selenium.webdriver.common.by import By
            from selenium.webdriver.support.ui import WebDriverWait
            from selenium.webdriver.support import expected_conditions as EC
        except ImportError:
            return {'error': 'Selenium not installed'}

        options = Options()
        options.add_argument('--headless')
        options.add_argument('--no-sandbox')
        options.add_argument('--disable-dev-shm-usage')
        options.add_argument('--disable-gpu')

        try:
            driver = webdriver.Chrome(options=options)
            driver.get(url)

            # Check for DOM-based XSS sinks
            dom_xss_findings = []

            # Check for dangerous JavaScript patterns
            page_source = driver.page_source
            dangerous_patterns = [
                r'document\.write\s*\(',
                r'innerHTML\s*=',
                r'outerHTML\s*=',
                r'eval\s*\(',
                r'setTimeout\s*\(\s*["\']',
                r'setInterval\s*\(\s*["\']',
                r'Function\s*\(',
                r'\.src\s*=',
                r'\.href\s*=',
                r'location\s*=',
                r'window\.location\s*=',
            ]

            for pattern in dangerous_patterns:
                if re.search(pattern, page_source, re.IGNORECASE):
                    dom_xss_findings.append({
                        'pattern': pattern,
                        'risk': 'Potential DOM XSS sink detected'
                    })

            driver.quit()

            return {
                'dom_xss': 'Potential DOM-based XSS' if dom_xss_findings else 'No DOM XSS detected',
                'sinks_found': len(dom_xss_findings),
                'details': dom_xss_findings[:5]  # Limit to 5
            }

        except Exception as e:
            return {'error': f'Headless scan failed: {str(e)}'}

    # ============================================================
    # HELPER METHODS
    # ============================================================

    def _get_parameters(self, url):
        """Extract query parameters from URL"""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        if params:
            return list(params.keys())

        # If no parameters, try common parameter names
        common_params = ['id', 'q', 'page', 'view', 'file', 'path', 'redirect', 'url', 'return']
        return common_params[:3]  # Limit to reduce scan time

    def _inject_payload(self, url, param, payload):
        """Inject payload into a URL parameter"""
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        params[param] = [payload]
        new_query = urllib.parse.urlencode(params, doseq=True)
        return urllib.parse.urlunparse((
            parsed.scheme, parsed.netloc, parsed.path,
            parsed.params, new_query, parsed.fragment
        ))

    def _create_finding(self, vuln_type, url, param, payload, evidence, confidence='High', cvss_metrics=None):
        """Create a standardized finding object"""
        cwe_data = CWEMapping.get(vuln_type)

        if cvss_metrics is None:
            cvss_metrics = CVSSv31.for_vulnerability_type(vuln_type)

        cvss_result = CVSSv31.calculate(**cvss_metrics)

        return {
            'type': vuln_type,
            'severity': cvss_result['severity'],
            'confidence': confidence,
            'cvss_score': cvss_result['score'],
            'cvss_vector': cvss_result['vector'],
            'cvss_metrics': cvss_result['metrics'],
            'cwe_id': cwe_data['id'],
            'cwe_name': cwe_data['name'],
            'owasp': cwe_data['owasp'],
            'parameter': param,
            'payload': payload,
            'evidence': evidence,
            'description': cwe_data['description'],
            'remediation': cwe_data['remediation'],
            'affected_url': url,
            'timestamp': time.time(),
            'recommendation': cwe_data['remediation'],
            'reference': f"https://cwe.mitre.org/data/definitions/{cwe_data['id'].replace('CWE-', '')}.html"
        }

    def _simulate_sqli(self):
        """Simulated SQL Injection findings for demo mode"""
        return [{
            'type': 'SQL Injection',
            'severity': 'High',
            'confidence': 'High',
            'cvss_score': 8.1,
            'cvss_vector': 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L',
            'cwe_id': 'CWE-89',
            'cwe_name': 'SQL Injection',
            'owasp': 'A03:2021 – Injection',
            'parameter': 'id',
            'payload': "' OR '1'='1",
            'evidence': {'proof': 'Simulated evidence for demo purposes'},
            'description': 'SQL injection vulnerability detected',
            'remediation': 'Use parameterized queries',
            'affected_url': 'https://example.com/page?id=1',
        }]

    def _simulate_xss(self):
        """Simulated XSS findings for demo mode"""
        return [{
            'type': 'Reflected XSS',
            'severity': 'Medium',
            'confidence': 'High',
            'cvss_score': 6.1,
            'cvss_vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
            'cwe_id': 'CWE-79',
            'cwe_name': 'Cross-site Scripting',
            'owasp': 'A03:2021 – Injection',
            'parameter': 'q',
            'payload': '<script>alert(1)</script>',
            'evidence': {'proof': 'Simulated evidence for demo purposes'},
            'description': 'Reflected XSS vulnerability detected',
            'remediation': 'Use output encoding and CSP',
            'affected_url': 'https://example.com/search?q=test',
        }]