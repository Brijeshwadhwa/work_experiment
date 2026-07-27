import socket

class PortsModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode

    def scan(self, domain):
        if self.simulation_mode:
            return {'open_ports': [80, 443], 'total_scanned': 10}
        common = [80, 443, 22, 21, 25, 3306, 5432, 6379, 27017, 8080]
        open_ports = []
        for p in common:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1)
                if s.connect_ex((domain, p)) == 0:
                    open_ports.append(p)
                s.close()
            except:
                pass
        return {'open_ports': open_ports, 'total_scanned': len(common)}