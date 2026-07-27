import dns.resolver

class DNSModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode

    def lookup(self, domain):
        if self.simulation_mode:
            return {'A': ['1.1.1.1'], 'MX': ['mail.example.com'], 'NS': ['ns1.example.com'], 'TXT': ['v=spf1'], 'CNAME': []}
        records = {}
        for r in ['A', 'MX', 'NS', 'TXT', 'CNAME']:
            try:
                answers = dns.resolver.resolve(domain, r)
                records[r] = [str(a) for a in answers]
            except:
                records[r] = []
        return records