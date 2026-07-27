"""
CWE (Common Weakness Enumeration) mappings for vulnerability types
"""

class CWEMapping:
    """Maps vulnerability types to CWE IDs, names, and OWASP categories"""

    CWE_DATA = {
        'SQL Injection': {
            'id': 'CWE-89',
            'name': 'Improper Neutralization of Special Elements used in an SQL Command',
            'owasp': 'A03:2021 – Injection',
            'description': 'The product constructs all or part of an SQL command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended SQL command when it is sent to a downstream component.',
            'remediation': 'Use parameterized queries (prepared statements) with bound parameters. Use an ORM that automatically escapes inputs. Apply the principle of least privilege for database accounts.',
        },
        'XSS': {
            'id': 'CWE-79',
            'name': 'Improper Neutralization of Input During Web Page Generation',
            'owasp': 'A03:2021 – Injection',
            'description': 'The product does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page that is served to other users.',
            'remediation': 'Use context-aware output encoding. Implement Content Security Policy (CSP). Use frameworks that automatically escape output.',
        },
        'Command Injection': {
            'id': 'CWE-77',
            'name': 'Improper Neutralization of Special Elements used in a Command',
            'owasp': 'A03:2021 – Injection',
            'description': 'The product constructs all or part of a command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended command.',
            'remediation': 'Avoid using shell commands where possible. Use language-specific APIs instead of shell execution. Validate and sanitize all inputs.',
        },
        'Directory Traversal': {
            'id': 'CWE-22',
            'name': 'Improper Limitation of a Pathname to a Restricted Directory',
            'owasp': 'A01:2021 – Broken Access Control',
            'description': 'The product uses external input to construct a pathname that is intended to identify a file or directory that is located underneath a restricted parent directory, but the product does not properly neutralize special elements within the pathname that can cause the pathname to resolve to a location that is outside of the restricted directory.',
            'remediation': 'Use a whitelist of allowed paths. Normalize paths before validation. Use a chroot jail or containerization.',
        },
        'Open Redirect': {
            'id': 'CWE-601',
            'name': 'URL Redirection to Untrusted Site',
            'owasp': 'A04:2021 – Insecure Design',
            'description': 'A web application accepts a user-controlled input that specifies a link to an external site, and uses that link in a Redirect. This simplifies phishing attacks.',
            'remediation': 'Maintain a whitelist of allowed redirect targets. Use relative paths instead of full URLs. Validate and sanitize redirect parameters.',
        },
        'Missing Security Headers': {
            'id': 'CWE-693',
            'name': 'Protection Mechanism Failure',
            'owasp': 'A05:2021 – Security Misconfiguration',
            'description': 'The product does not use or incorrectly uses a protection mechanism that provides sufficient defense against directed attacks against the product.',
            'remediation': 'Implement security headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy.',
        },
        'Weak SSL/TLS': {
            'id': 'CWE-327',
            'name': 'Use of a Broken or Risky Cryptographic Algorithm',
            'owasp': 'A02:2021 – Cryptographic Failures',
            'description': 'The product uses a broken or risky cryptographic algorithm or protocol.',
            'remediation': 'Use TLS 1.2 or higher. Disable weak ciphers (RC4, 3DES, NULL). Enable HSTS. Use strong certificate key lengths (2048+ bits).',
        },
        'JWT Weakness': {
            'id': 'CWE-347',
            'name': 'Improper Verification of Cryptographic Signature',
            'owasp': 'A02:2021 – Cryptographic Failures',
            'description': 'The product does not verify, or incorrectly verifies, the cryptographic signature for data.',
            'remediation': 'Always verify JWT signatures. Use strong signing algorithms (RS256, ES256). Set appropriate expiration times. Validate the issuer and audience.',
        },
        'Missing CSP': {
            'id': 'CWE-1021',
            'name': 'Improper Restriction of Rendered UI Layers or Frames',
            'owasp': 'A05:2021 – Security Misconfiguration',
            'description': 'The product does not restrict or incorrectly restricts frame objects or UI layers that belong to another application or domain, which can lead to user confusion or spoofing attacks.',
            'remediation': 'Implement Content Security Policy (CSP) with appropriate directives. Use frame-ancestors to restrict framing.',
        },
    }

    @classmethod
    def get(cls, vuln_type):
        """Get CWE data for a vulnerability type"""
        return cls.CWE_DATA.get(vuln_type, {
            'id': 'CWE-Unknown',
            'name': 'Unknown Weakness',
            'owasp': 'Other',
            'description': 'No CWE mapping available.',
            'remediation': 'Investigate and remediate based on best practices.',
        })

    @classmethod
    def get_cwe_id(cls, vuln_type):
        """Get just the CWE ID"""
        return cls.get(vuln_type)['id']

    @classmethod
    def get_owasp(cls, vuln_type):
        """Get OWASP category"""
        return cls.get(vuln_type)['owasp']