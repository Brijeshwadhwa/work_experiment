"""
CVSS v3.1 Base Score Calculator
Based on FIRST.org CVSS v3.1 Specification
"""

class CVSSv31:
    """CVSS v3.1 Base Score calculator with severity mapping"""

    # Severity ratings
    SEVERITY_NONE = (0.0, 0.0)
    SEVERITY_LOW = (0.1, 3.9)
    SEVERITY_MEDIUM = (4.0, 6.9)
    SEVERITY_HIGH = (7.0, 8.9)
    SEVERITY_CRITICAL = (9.0, 10.0)

    # Metric values and their scores
    METRICS = {
        'AV': {  # Attack Vector
            'N': 0.85,   # Network
            'A': 0.62,   # Adjacent
            'L': 0.55,   # Local
            'P': 0.20,   # Physical
        },
        'AC': {  # Attack Complexity
            'L': 0.77,   # Low
            'H': 0.44,   # High
        },
        'PR': {  # Privileges Required
            'N': 0.85,   # None
            'L': 0.62,   # Low
            'H': 0.27,   # High
        },
        'UI': {  # User Interaction
            'N': 0.85,   # None
            'R': 0.62,   # Required
        },
        'S': {   # Scope
            'U': 6.42,   # Unchanged
            'C': 7.52,   # Changed
        },
        'C': {   # Confidentiality Impact
            'N': 0.0,
            'L': 0.22,
            'H': 0.56,
        },
        'I': {   # Integrity Impact
            'N': 0.0,
            'L': 0.22,
            'H': 0.56,
        },
        'A': {   # Availability Impact
            'N': 0.0,
            'L': 0.22,
            'H': 0.56,
        },
    }

    @classmethod
    def calculate(cls, av='N', ac='L', pr='N', ui='N', s='U', c='H', i='H', a='H'):
        """
        Calculate CVSS v3.1 Base Score
        Returns: (score, severity, vector_string)
        """
        # Exploitability sub-score
        esc = 8.22 * cls.METRICS['AV'][av] * cls.METRICS['AC'][ac] * cls.METRICS['PR'][pr] * cls.METRICS['UI'][ui]

        # Impact sub-score (ISC)
        c_val = cls.METRICS['C'][c]
        i_val = cls.METRICS['I'][i]
        a_val = cls.METRICS['A'][a]

        if s == 'U':
            isc = 1 - ((1 - c_val) * (1 - i_val) * (1 - a_val))
            score = min(isc + esc, 10.0) if isc > 0 else 0
        else:  # Scope Changed
            isc = 1 - ((1 - c_val) * (1 - i_val) * (1 - a_val))
            isc_modified = min(1 - ((1 - c_val * 0.51) * (1 - i_val * 0.51) * (1 - a_val * 0.51)), 0.915)
            score = min(isc_modified + esc, 10.0) if isc > 0 else 0

        score = round(score, 1)
        severity = cls.get_severity(score)

        # Build vector string
        vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"

        return {
            'score': score,
            'severity': severity,
            'vector': vector,
            'metrics': {
                'attack_vector': av,
                'attack_complexity': ac,
                'privileges_required': pr,
                'user_interaction': ui,
                'scope': s,
                'confidentiality': c,
                'integrity': i,
                'availability': a,
            }
        }

    @classmethod
    def get_severity(cls, score):
        """Map score to severity rating"""
        if score == 0:
            return 'None'
        elif score <= 3.9:
            return 'Low'
        elif score <= 6.9:
            return 'Medium'
        elif score <= 8.9:
            return 'High'
        else:
            return 'Critical'

    @classmethod
    def for_vulnerability_type(cls, vuln_type):
        """Get appropriate CVSS metrics for a vulnerability type"""
        defaults = {
            'SQL Injection': {
                'av': 'N', 'ac': 'L', 'pr': 'L', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'L'
            },
            'XSS': {
                'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'C', 'c': 'L', 'i': 'L', 'a': 'N'
            },
            'Command Injection': {
                'av': 'N', 'ac': 'L', 'pr': 'L', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'H'
            },
            'Directory Traversal': {
                'av': 'N', 'ac': 'L', 'pr': 'L', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'N', 'a': 'N'
            },
            'Open Redirect': {
                'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'C', 'c': 'N', 'i': 'L', 'a': 'N'
            },
            'Missing Security Headers': {
                'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'N', 'i': 'L', 'a': 'N'
            },
            'Weak SSL/TLS': {
                'av': 'N', 'ac': 'H', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'N', 'a': 'N'
            },
        }
        return defaults.get(vuln_type, defaults['SQL Injection'])