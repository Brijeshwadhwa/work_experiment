"""
Risk Engine with Weighted Scoring Model
Enterprise-grade risk assessment with CVSS integration
"""

class RiskModule:
    def __init__(self, simulation_mode=False):
        self.simulation_mode = simulation_mode

        # OWASP Top 10 2021 Mapping
        self.owasp_mapping = {
            'SQL Injection': 'A03:2021 – Injection',
            'XSS': 'A03:2021 – Injection',
            'Command Injection': 'A03:2021 – Injection',
            'Directory Traversal': 'A01:2021 – Broken Access Control',
            'Open Redirect': 'A04:2021 – Insecure Design',
            'Missing Security Headers': 'A05:2021 – Security Misconfiguration',
            'Missing CSP': 'A05:2021 – Security Misconfiguration',
            'Weak SSL/TLS': 'A02:2021 – Cryptographic Failures',
            'JWT Weakness': 'A02:2021 – Cryptographic Failures',
            'CSRF': 'A08:2021 – Software and Data Integrity Failures',
        }

        # Weight factors for risk calculation
        self.WEIGHTS = {
            'cvss_score': 0.40,
            'confidence': 0.25,
            'exploitability': 0.20,
            'business_impact': 0.15,
        }

    def calculate(self, results):
        """
        Calculate comprehensive risk score and security grade.
        Returns: {
            'score': int (0-100),
            'grade': str (A+, A, B, C, D, F),
            'risk_level': str,
            'findings': dict with severity counts
        }
        """
        vulns = results.get('vulnerabilities', [])
        headers = results.get('security_headers', {})
        ssl_info = results.get('ssl', {})
        open_ports = results.get('open_ports', {}).get('open_ports', [])

        # 1. Calculate base risk from vulnerabilities using CVSS
        vuln_risk = self._calculate_vulnerability_risk(vulns)

        # 2. Calculate configuration risk
        config_risk = self._calculate_configuration_risk(headers, ssl_info, open_ports)

        # 3. Calculate exposure risk
        exposure_risk = self._calculate_exposure_risk(open_ports)

        # Weighted combination
        total_risk = (vuln_risk * 0.55) + (config_risk * 0.30) + (exposure_risk * 0.15)

        # Ensure 0-100 range
        score = min(max(round(total_risk), 0), 100)

        # Determine grade
        grade = self._get_grade(score)

        # Determine risk level
        risk_level = self._get_risk_level(score)

        # Count findings by severity
        severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
        for v in vulns:
            sev = v.get('severity', 'Info')
            if sev in severity_counts:
                severity_counts[sev] += 1
            else:
                severity_counts['Info'] += 1

        return {
            'score': score,
            'grade': grade,
            'risk_level': risk_level,
            'findings': severity_counts,
            'vuln_risk_contribution': round(vuln_risk * 0.55),
            'config_risk_contribution': round(config_risk * 0.30),
            'exposure_risk_contribution': round(exposure_risk * 0.15),
        }

    def _calculate_vulnerability_risk(self, vulns):
        """
        Calculate risk from vulnerabilities using CVSS scores.
        Only HIGH confidence findings contribute to risk.
        """
        if not vulns:
            return 0

        total_cvss = 0
        weighted_vulns = 0

        for v in vulns:
            # Only HIGH confidence findings contribute to risk
            confidence = v.get('confidence', 'Low')
            if confidence != 'High':
                continue

            cvss_score = v.get('cvss_score', 0)
            if cvss_score > 0:
                # Map CVSS to 0-100 scale
                normalized = (cvss_score / 10.0) * 100
                total_cvss += normalized
                weighted_vulns += 1

        if weighted_vulns == 0:
            return 0

        # Average CVSS score
        avg = total_cvss / weighted_vulns

        # Apply severity weighting
        # Critical findings get higher weight
        return min(avg * 1.1, 100)

    def _calculate_configuration_risk(self, headers, ssl_info, open_ports):
        """
        Calculate risk from misconfigurations (headers, SSL, ports)
        """
        risk = 0

        # Headers analysis
        if isinstance(headers, dict) and 'error' not in headers:
            # Count missing critical headers
            critical_headers = [
                'Strict-Transport-Security',
                'Content-Security-Policy',
                'X-Frame-Options',
                'X-Content-Type-Options',
            ]
            missing = sum(1 for h in critical_headers if not headers.get(h, {}).get('present', False))
            risk += missing * 8  # 8 points per missing critical header

        # SSL analysis
        if not ssl_info.get('valid', False):
            risk += 20

        # Open ports analysis
        dangerous_ports = [22, 21, 23, 25, 53, 110, 143, 993, 995, 3306, 5432, 6379, 27017]
        dangerous_found = [p for p in open_ports if p in dangerous_ports]
        risk += len(dangerous_found) * 5

        return min(risk, 100)

    def _calculate_exposure_risk(self, open_ports):
        """
        Calculate risk from exposed services
        """
        risk = 0
        # More open ports = higher attack surface
        if open_ports:
            risk += min(len(open_ports) * 2, 20)

        # Specific high-risk services
        high_risk_ports = [22, 21, 23, 3389, 5900, 5800]
        if any(p in open_ports for p in high_risk_ports):
            risk += 15

        return min(risk, 100)

    def _get_grade(self, score):
        """Convert numeric score to letter grade"""
        if score <= 10:
            return 'A+'
        elif score <= 20:
            return 'A'
        elif score <= 35:
            return 'B'
        elif score <= 55:
            return 'C'
        elif score <= 75:
            return 'D'
        else:
            return 'F'

    def _get_risk_level(self, score):
        """Get descriptive risk level"""
        if score <= 10:
            return 'Minimal'
        elif score <= 25:
            return 'Low'
        elif score <= 45:
            return 'Medium'
        elif score <= 65:
            return 'High'
        else:
            return 'Critical'

    def get_owasp_category(self, vuln_type):
        """Get OWASP category for a vulnerability type"""
        return self.owasp_mapping.get(vuln_type, 'Other')

    def generate_executive_summary(self, results):
        """Generate executive summary from scan results"""
        risk_data = self.calculate(results)
        vulns = results.get('vulnerabilities', [])
        findings = risk_data.get('findings', {})

        # Top recommendations
        recommendations = []
        for v in vulns:
            if v.get('confidence') == 'High':
                rec = v.get('remediation', '')
                if rec and len(recommendations) < 3:
                    recommendations.append(rec)

        return {
            'overall_grade': risk_data['grade'],
            'risk_level': risk_data['risk_level'],
            'total_findings': sum(findings.values()),
            'critical': findings.get('Critical', 0),
            'high': findings.get('High', 0),
            'medium': findings.get('Medium', 0),
            'low': findings.get('Low', 0),
            'attack_surface': len(results.get('open_ports', {}).get('open_ports', [])),
            'compliance_status': self._get_compliance_status(vulns),
            'top_recommendations': recommendations[:3],
            'risk_score': risk_data['score'],
        }

    def _get_compliance_status(self, vulns):
        """Determine compliance status based on findings"""
        # Check for critical findings that would impact compliance
        critical_types = ['SQL Injection', 'Command Injection', 'XSS']
        for v in vulns:
            if v.get('type') in critical_types and v.get('confidence') == 'High':
                return 'Non-Compliant'
        return 'Partially Compliant'