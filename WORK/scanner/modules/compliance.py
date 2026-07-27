class ComplianceModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode
        self.compliance_mapping = {
            'GDPR': ['Missing Security Headers', 'Open Ports', 'SSL Issues'],
            'SOC2': ['SSL Issues', 'Missing Security Headers', 'Open Ports'],
        }

    def map(self, findings):
        mapping = {'GDPR': [], 'SOC2': []}
        for finding in findings:
            for comp, keywords in self.compliance_mapping.items():
                if any(kw in finding['type'] for kw in keywords):
                    mapping[comp].append(finding['type'])
        return mapping