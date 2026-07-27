import jwt
from ..utils import session
class JWTModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode
        self.session = session

    def analyze(self, url):
        if self.simulation_mode:
            return {'error': 'No JWT found'}
        try:
            resp = self.session.get(url, timeout=10)
            auth = resp.headers.get('Authorization', '')
            if auth.startswith('Bearer '):
                token = auth.split(' ')[1]
            else:
                token = self.session.cookies.get('jwt') or self.session.cookies.get('token')
            if token:
                decoded = jwt.decode(token, options={'verify_signature': False})
                return {'token': token, 'decoded': decoded, 'algorithm': jwt.get_unverified_header(token).get('alg')}
            return {'error': 'No JWT found'}
        except Exception as e:
            return {'error': str(e)}