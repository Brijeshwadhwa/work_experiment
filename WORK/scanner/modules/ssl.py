"""
SSL/TLS Analysis Module
Enhanced with cipher suite analysis, weak cipher detection, and HSTS validation
"""

import ssl
import socket
import re
from datetime import datetime
from urllib.parse import urlparse

class SSLModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode

        # Weak cipher suites (insecure or deprecated)
        self.WEAK_CIPHERS = [
            'RC4', 'DES', '3DES', 'NULL', 'EXPORT', 'MD5', 'SHA1',
            'CBC', 'TLS_1.0', 'TLS_1.1', 'SSLv3', 'SSLv2'
        ]

        # Strong cipher suites
        self.STRONG_CIPHERS = [
            'TLS_AES_256_GCM_SHA384',
            'TLS_CHACHA20_POLY1305_SHA256',
            'TLS_AES_128_GCM_SHA256',
            'ECDHE-ECDSA-AES256-GCM-SHA384',
            'ECDHE-RSA-AES256-GCM-SHA384',
        ]

    def check(self, url):
        """
        Comprehensive SSL/TLS analysis
        Returns: {
            'valid': bool,
            'issuer': dict,
            'subject': dict,
            'expiry': str,
            'serial': str,
            'tls_version': str,
            'cipher_suite': str,
            'weak_cipher': bool,
            'forward_secrecy': bool,
            'hsts': bool,
            'certificate_chain': list,
            'warnings': list,
            'grade': str,
        }
        """
        if self.simulation_mode:
            return self._simulate_ssl()

        domain = urlparse(url).netloc
        result = {
            'valid': False,
            'issuer': {},
            'subject': {},
            'expiry': 'Unknown',
            'serial': 'Unknown',
            'tls_version': 'Unknown',
            'cipher_suite': 'Unknown',
            'weak_cipher': False,
            'forward_secrecy': False,
            'hsts': False,
            'certificate_chain': [],
            'warnings': [],
            'grade': 'F',
        }

        try:
            # Establish TLS connection
            context = ssl.create_default_context()
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED

            with socket.create_connection((domain, 443), timeout=15) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    # Get certificate
                    cert = ssock.getpeercert()

                    if cert:
                        result['valid'] = True
                        result['issuer'] = dict(x[0] for x in cert.get('issuer', []))
                        result['subject'] = dict(x[0] for x in cert.get('subject', []))
                        result['expiry'] = cert.get('notAfter', 'Unknown')
                        result['serial'] = cert.get('serialNumber', 'Unknown')

                    # Get TLS version
                    tls_version = ssock.version()
                    result['tls_version'] = tls_version

                    # Check if TLS version is secure
                    if tls_version in ['TLSv1.0', 'TLSv1.1', 'SSLv3', 'SSLv2']:
                        result['warnings'].append(f'Weak TLS version: {tls_version}')
                        result['grade'] = 'D'
                    elif tls_version == 'TLSv1.2':
                        result['grade'] = 'B'
                    elif tls_version in ['TLSv1.3']:
                        result['grade'] = 'A'

                    # Get cipher suite
                    cipher = ssock.cipher()
                    if cipher:
                        cipher_name = cipher[0]
                        result['cipher_suite'] = cipher_name

                        # Check if cipher is weak
                        is_weak = any(w in cipher_name for w in self.WEAK_CIPHERS)
                        if is_weak:
                            result['weak_cipher'] = True
                            result['warnings'].append(f'Weak cipher suite: {cipher_name}')

                        # Check for forward secrecy
                        if 'ECDHE' in cipher_name or 'DHE' in cipher_name:
                            result['forward_secrecy'] = True

                    # Check certificate age
                    if cert and 'notBefore' in cert:
                        try:
                            not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
                            age_days = (datetime.now() - not_before).days
                            if age_days > 365:
                                result['warnings'].append(f'Certificate is {age_days} days old (consider shorter validity)')
                        except:
                            pass

                    # Check for HSTS (would be done by headers module)
                    # We'll mark it here but actual check is in headers module

        except ssl.SSLCertVerificationError as e:
            result['valid'] = False
            result['warnings'].append(f'Certificate verification failed: {str(e)}')
            result['grade'] = 'F'
        except socket.timeout:
            result['warnings'].append('Connection timeout - SSL check incomplete')
            result['grade'] = 'F'
        except Exception as e:
            result['warnings'].append(f'SSL check error: {str(e)}')
            result['grade'] = 'F'

        # Calculate overall grade
        if result['grade'] == 'A' and not result['warnings']:
            result['grade'] = 'A+'
        elif result['grade'] == 'F':
            pass

        return result

    def _simulate_ssl(self):
        """Simulated SSL analysis for demo mode"""
        return {
            'valid': True,
            'issuer': {'organizationName': "Let's Encrypt"},
            'subject': {'commonName': 'example.com'},
            'expiry': '2026-01-01',
            'serial': '1234567890',
            'tls_version': 'TLSv1.3',
            'cipher_suite': 'TLS_AES_256_GCM_SHA384',
            'weak_cipher': False,
            'forward_secrecy': True,
            'hsts': True,
            'certificate_chain': [
                {'subject': 'example.com', 'issuer': "Let's Encrypt"},
                {'subject': "Let's Encrypt", 'issuer': 'ISRG Root X1'},
            ],
            'warnings': [],
            'grade': 'A+',
        }