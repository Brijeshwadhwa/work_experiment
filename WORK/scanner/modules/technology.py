"""
Technology Detection Module
Enhanced with comprehensive fingerprinting for frameworks, CMS, and CDNs
"""

import re
from bs4 import BeautifulSoup

class TechnologyModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode
        self.session = None

        # Technology detection patterns
        self.patterns = {
            # Web Servers
            'nginx': re.compile(r'nginx', re.I),
            'apache': re.compile(r'apache', re.I),
            'iis': re.compile(r'microsoft-iis', re.I),
            'litespeed': re.compile(r'litespeed', re.I),
            'caddy': re.compile(r'caddy', re.I),

            # JavaScript Frameworks
            'react': re.compile(r'react|react-dom', re.I),
            'angular': re.compile(r'angular|ng-', re.I),
            'vue': re.compile(r'vue\.js|v-', re.I),
            'jquery': re.compile(r'jquery', re.I),
            'bootstrap': re.compile(r'bootstrap', re.I),
            'tailwind': re.compile(r'tailwind', re.I),

            # CMS
            'wordpress': re.compile(r'wp-content|wp-includes|wordpress', re.I),
            'drupal': re.compile(r'drupal|drupal.settings', re.I),
            'joomla': re.compile(r'joomla|Joomla!', re.I),
            'shopify': re.compile(r'shopify|cdn.shopify', re.I),

            # Backend Frameworks
            'django': re.compile(r'django|csrfmiddlewaretoken', re.I),
            'flask': re.compile(r'flask|__flask', re.I),
            'laravel': re.compile(r'laravel|_token', re.I),
            'rails': re.compile(r'rails|authenticity_token', re.I),
            'express': re.compile(r'express|connect.sid', re.I),
            'nextjs': re.compile(r'_next/static|next/dist', re.I),

            # CDN / Cloud
            'cloudflare': re.compile(r'cloudflare|cf-ray', re.I),
            'aws': re.compile(r'aws|amazonaws|x-amz', re.I),
            'azure': re.compile(r'azure|windows.net|x-ms', re.I),
            'gcp': re.compile(r'googleapis|cloud.google', re.I),
            'vercel': re.compile(r'vercel|now.sh|_vercel', re.I),
            'netlify': re.compile(r'netlify|_netlify', re.I),
            'fastly': re.compile(r'fastly|x-served-by', re.I),
            'akamai': re.compile(r'akamai|x-akamai', re.I),
        }

    def detect(self, url):
        """
        Detect technologies used by the target
        Returns: dict of detected technologies
        """
        if self.simulation_mode:
            return self._simulate_technologies()

        try:
            import requests
            session = requests.Session()
            session.headers.update({'User-Agent': 'CyberScan-Terminal/2.0'})
            resp = session.get(url, timeout=15)
            text = resp.text
            headers = resp.headers
        except Exception:
            return {}

        detected = {}

        # Check headers
        server = headers.get('Server', '')
        if server:
            if 'nginx' in server.lower():
                detected['Web Server'] = 'Nginx'
            elif 'apache' in server.lower():
                detected['Web Server'] = 'Apache'
            elif 'iis' in server.lower():
                detected['Web Server'] = 'IIS'
            elif 'litespeed' in server.lower():
                detected['Web Server'] = 'LiteSpeed'
            elif 'caddy' in server.lower():
                detected['Web Server'] = 'Caddy'
            else:
                detected['Web Server'] = server[:50]

        # Check X-Powered-By
        x_powered = headers.get('X-Powered-By', '')
        if x_powered:
            detected['Powered By'] = x_powered

        # Check Cloudflare
        if 'cf-ray' in headers:
            detected['CDN/WAF'] = 'Cloudflare'
        elif 'x-amzn-requestid' in headers:
            detected['Cloud'] = 'AWS'
        elif 'x-azure-ref' in headers:
            detected['Cloud'] = 'Azure'

        # Parse HTML
        try:
            soup = BeautifulSoup(text, 'html.parser')
        except:
            soup = None

        if soup:
            # Check meta generators
            generator = soup.find('meta', attrs={'name': 'generator'})
            if generator and generator.get('content'):
                detected['CMS/Framework'] = generator.get('content')[:50]

            # Check for JavaScript libraries
            scripts = soup.find_all('script', src=True)
            js_libs = set()
            for script in scripts:
                src = script.get('src', '')
                for tech, pattern in self.patterns.items():
                    if pattern.search(src) and tech not in ['Web Server', 'CDN/WAF', 'Cloud', 'CMS/Framework']:
                        js_libs.add(tech)

            if js_libs:
                detected['JS Libraries'] = ', '.join(sorted(js_libs)[:5])

            # Check for CSS frameworks
            links = soup.find_all('link', rel='stylesheet')
            for link in links:
                href = link.get('href', '')
                if 'bootstrap' in href.lower():
                    detected['CSS Framework'] = 'Bootstrap'
                elif 'tailwind' in href.lower():
                    detected['CSS Framework'] = 'Tailwind'

        return detected

    def detect_waf(self, url):
        """
        Detect WAF (Web Application Firewall) based on response headers
        """
        if self.simulation_mode:
            return 'Cloudflare'

        try:
            import requests
            session = requests.Session()
            session.headers.update({'User-Agent': 'CyberScan-Terminal/2.0'})
            resp = session.get(url, timeout=10)
            headers = resp.headers
        except Exception:
            return 'Unknown'

        waf_signatures = {
            'Cloudflare': ['cf-ray', 'cf-cache-status'],
            'AWS WAF': ['x-amzn-requestid', 'x-amzn-trace-id'],
            'Sucuri': ['x-sucuri-id', 'x-sucuri-cache'],
            'Akamai': ['x-akamai-transformed', 'x-akamai-request-id'],
            'Imperva': ['x-iinfo', 'x-cdn'],
            'F5': ['x-wa-info', 'x-aspnet-version'],
            'Fortinet': ['x-fortinet', 'x-fgt'],
            'Barracuda': ['x-barracuda', 'x-bw'],
            'ModSecurity': ['x-mod-security'],
            'Fastly': ['x-served-by', 'x-cache'],
            'Azure Front Door': ['x-azure-ref', 'x-azure-fdid'],
        }

        for waf, sigs in waf_signatures.items():
            for sig in sigs:
                if sig in headers:
                    return waf

        return 'None detected'

    def _simulate_technologies(self):
        """Simulated technology detection"""
        return {
            'Web Server': 'Nginx',
            'CMS/Framework': 'WordPress',
            'JS Libraries': 'jQuery, React',
            'CSS Framework': 'Bootstrap',
            'CDN/WAF': 'Cloudflare',
            'Cloud': 'AWS',
        }