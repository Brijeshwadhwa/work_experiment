import requests
from urllib.parse import urlparse

session = requests.Session()
session.headers.update({
    "User-Agent": "CyberScan-Terminal/2.0"
})

def safe_request(method, url, **kwargs):
    """
    Wrapper around the shared requests session.
    """
    return session.request(method, url, **kwargs)

def extract_domain(url):
    """
    Extract the hostname from a URL.

    Example:
    https://example.com/test?id=1
    ->
    example.com
    """
    parsed = urlparse(url)

    if parsed.netloc:
        return parsed.netloc

    return parsed.path