from ..utils import safe_request

class RobotsModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode

    def parse(self, url):
        if self.simulation_mode:
            return {'raw': 'User-agent: *\nDisallow: /admin', 'disallowed': ['Disallow: /admin']}
        try:
            base = url.rstrip('/')
            r = safe_request('GET', base + '/robots.txt', timeout=10)
            if r.status_code == 200:
                return {'raw': r.text, 'disallowed': [l for l in r.text.split('\n') if l.startswith('Disallow:')]}
            return {'error': 'robots.txt not found'}
        except:
            return {'error': 'Could not fetch'}