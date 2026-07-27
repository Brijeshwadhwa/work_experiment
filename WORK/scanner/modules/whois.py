import whois

class WhoisModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode

    def lookup(self, domain):
        if self.simulation_mode:
            return {'registrar': 'GoDaddy', 'creation_date': '2020-01-01', 'expiration_date': '2025-01-01', 'name_servers': ['ns1.goDaddy.com']}
        try:
            w = whois.whois(domain)
            return {
                'registrar': w.registrar,
                'creation_date': str(w.creation_date),
                'expiration_date': str(w.expiration_date),
                'name_servers': w.name_servers
            }
        except:
            return {'error': 'WHOIS failed'}