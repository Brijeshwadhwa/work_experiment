"""
Evidence capture for vulnerability findings
"""

import time
from datetime import datetime

class Evidence:
    """Captures and stores evidence for a vulnerability finding"""

    @classmethod
    def create(cls, vuln_type, url, payload, request_data=None, response_data=None, proof=None):
        """
        Create an evidence object for a finding
        Returns a structured evidence dictionary
        """
        evidence = {
            'vulnerability_type': vuln_type,
            'timestamp': datetime.now().isoformat(),
            'url': url,
            'payload': payload,
            'request': {
                'method': request_data.get('method', 'GET') if request_data else 'GET',
                'url': request_data.get('url', url) if request_data else url,
                'headers': request_data.get('headers', {}) if request_data else {},
                'body': request_data.get('body', None) if request_data else None,
            },
            'response': {
                'status_code': response_data.get('status_code', 0) if response_data else 0,
                'headers': response_data.get('headers', {}) if response_data else {},
                'body_snippet': cls._truncate(response_data.get('body', ''), 500) if response_data else '',
                'full_body': response_data.get('body', '') if response_data else '',
            },
            'proof': proof or 'Evidence captured during automated scan.',
            'confidence': 'Medium',  # Will be updated by scanner
        }
        return evidence

    @classmethod
    def _truncate(cls, text, max_length=500):
        """Truncate text to max_length with ellipsis"""
        if not text:
            return ''
        if len(text) <= max_length:
            return text
        return text[:max_length] + '...'

    @classmethod
    def from_response(cls, vuln_type, url, payload, response, request_data=None):
        """Create evidence from a requests.Response object"""
        return cls.create(
            vuln_type=vuln_type,
            url=url,
            payload=payload,
            request_data=request_data or {'method': 'GET', 'url': url},
            response_data={
                'status_code': response.status_code,
                'headers': dict(response.headers),
                'body': response.text,
            },
            proof=f"Response contained indicators of {vuln_type} vulnerability."
        )

    @classmethod
    def merge(cls, existing, new):
        """Merge evidence objects, keeping the most detailed"""
        if not existing:
            return new
        # Keep the one with more data
        if len(existing.get('response', {}).get('body_snippet', '')) < len(new.get('response', {}).get('body_snippet', '')):
            return new
        return existing