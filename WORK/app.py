from flask import Flask, render_template, request, jsonify, send_file
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from scanner import CyberScanner
import json
import csv
import io
from datetime import datetime
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT

app = Flask(__name__)
app.config['SECRET_KEY'] = 'change-this-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///scans.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
CORS(app)

# ---------- Database Model ----------
class ScanHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.String(255), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    risk_score = db.Column(db.Integer)
    results_json = db.Column(db.Text)

with app.app_context():
    db.create_all()

# ---------- Routes ----------
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def start_scan():
    data = request.get_json()
    url = data.get('url')
    if not url:
        return jsonify({'error': 'URL required'}), 400

    simulation = data.get('simulation', False)
    scanner = CyberScanner(simulation_mode=simulation)
    results = scanner.full_scan(url)

    risk = results.get("risk_score", {})

    history = ScanHistory(
        url=url,
        risk_score=risk.get("score", 0),
        results_json=json.dumps(results)
    )
    
    db.session.add(history)
    db.session.commit()
    results['scan_id'] = history.id

    return jsonify({'status': 'complete', 'results': results})

@app.route('/api/scan/quick', methods=['POST'])
def quick_scan():
    data = request.get_json()
    url = data.get('url')
    if not url:
        return jsonify({'error': 'URL required'}), 400
    scanner = CyberScanner()
    results = scanner.quick_scan(url)
    return jsonify(results)

@app.route('/api/history')
def get_history():
    scans = ScanHistory.query.order_by(ScanHistory.timestamp.desc()).limit(50).all()
    return jsonify([{
        'id': s.id,
        'url': s.url,
        'timestamp': s.timestamp.isoformat(),
        'risk_score': s.risk_score
    } for s in scans])

@app.route('/api/history/<int:scan_id>')
def get_scan_detail(scan_id):
    scan = ScanHistory.query.get(scan_id)
    if not scan:
        return jsonify({'error': 'Not found'}), 404
    return jsonify(json.loads(scan.results_json))

@app.route('/export/pdf/<int:scan_id>')
def export_pdf(scan_id):
    scan = ScanHistory.query.get(scan_id)
    if not scan:
        return jsonify({'error': 'Not found'}), 404
    results = json.loads(scan.results_json)

    filename = f"report_{scan_id}.pdf"
    doc = SimpleDocTemplate(filename, pagesize=A4, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=72)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='Title', fontSize=24, alignment=TA_CENTER, spaceAfter=20))
    styles.add(ParagraphStyle(name='SubTitle', fontSize=14, alignment=TA_LEFT, spaceAfter=10, textColor=colors.grey))
    styles.add(ParagraphStyle(name='Section', fontSize=16, spaceAfter=12, textColor=colors.darkblue))
    story = []

    # Cover Page
    story.append(Paragraph("CyberScan Security Report", styles['Title']))
    story.append(Spacer(1, 12))
    story.append(Paragraph(f"Target: {results['url']}", styles['SubTitle']))
    story.append(Paragraph(f"Scan Date: {results['timestamp']}", styles['SubTitle']))
    story.append(Paragraph(f"Risk Score: {results.get('risk_score', 0)}/100", styles['SubTitle']))
    story.append(Spacer(1, 24))

    # Executive Summary using RiskModule
    story.append(Paragraph("Executive Summary", styles['Section']))
    from scanner.modules.risk import RiskModule
    risk_module = RiskModule()
    summary = risk_module.generate_executive_summary(results)

    story.append(Paragraph(f"Overall Grade: {summary['overall_grade']}", styles['SubTitle']))
    story.append(Paragraph(f"Risk Level: {summary['risk_level']}", styles['SubTitle']))
    story.append(Paragraph(f"Total Findings: {summary['total_findings']}", styles['SubTitle']))
    story.append(Spacer(1, 12))

    # Severity breakdown
    severity_data = [
        ['Severity', 'Count'],
        ['Critical', str(summary['critical'])],
        ['High', str(summary['high'])],
        ['Medium', str(summary['medium'])],
        ['Low', str(summary['low'])],
    ]
    sev_table = Table(severity_data, colWidths=[100, 100])
    sev_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.grey),
        ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0), (-1,-1), 10),
        ('GRID', (0,0), (-1,-1), 1, colors.black),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 12))

    # Top Recommendations
    story.append(Paragraph("Top Recommendations", styles['Section']))
    for i, rec in enumerate(summary['top_recommendations'][:3], 1):
        story.append(Paragraph(f"{i}. {rec}", styles['Normal']))
    story.append(Spacer(1, 24))

    # Detailed Findings
    story.append(Paragraph("Detailed Findings", styles['Section']))
    vulns = results.get('vulnerabilities', [])
    if vulns:
        # Prepare table data
        table_data = [['Type', 'Severity', 'Confidence', 'CVSS', 'CWE']]
        for v in vulns:
            table_data.append([
                v.get('type', 'Unknown'),
                v.get('severity', 'Unknown'),
                v.get('confidence', 'Low'),
                str(v.get('cvss_score', 'N/A')),
                v.get('cwe_id', 'N/A')
            ])
        t = Table(table_data, colWidths=[120, 80, 80, 60, 80])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.grey),
            ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,-1), 9),
            ('BOTTOMPADDING', (0,0), (-1,0), 12),
            ('BACKGROUND', (0,1), (-1,-1), colors.beige),
            ('GRID', (0,0), (-1,-1), 1, colors.black),
        ]))
        story.append(t)
        story.append(Spacer(1, 12))

        # Add evidence for each finding
        for v in vulns:
            story.append(Paragraph(f"<b>{v.get('type')}</b>", styles['Normal']))
            if v.get('evidence'):
                evidence = v['evidence']
                if isinstance(evidence, dict):
                    proof = evidence.get('proof', 'No proof available')
                    story.append(Paragraph(f"<i>Evidence:</i> {proof}", styles['Normal']))
                else:
                    story.append(Paragraph(f"<i>Evidence:</i> {str(evidence)}", styles['Normal']))
            if v.get('remediation'):
                story.append(Paragraph(f"<i>Remediation:</i> {v['remediation']}", styles['Normal']))
            story.append(Spacer(1, 8))
    else:
        story.append(Paragraph("No vulnerabilities detected.", styles['Normal']))

    # Build PDF
    doc.build(story)
    return send_file(filename, as_attachment=True)

@app.route('/export/csv/<int:scan_id>')
def export_csv(scan_id):
    scan = ScanHistory.query.get(scan_id)
    if not scan:
        return jsonify({'error': 'Not found'}), 404
    results = json.loads(scan.results_json)
    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow(['Type', 'Severity', 'Confidence', 'CVSS', 'CWE', 'OWASP', 'Evidence'])
    for v in results.get('vulnerabilities', []):
        writer.writerow([
            v.get('type', ''),
            v.get('severity', ''),
            v.get('confidence', ''),
            v.get('cvss_score', ''),
            v.get('cwe_id', ''),
            v.get('owasp', ''),
            v.get('evidence', {}).get('proof', '') if isinstance(v.get('evidence'), dict) else v.get('evidence', '')
        ])
    output = si.getvalue()
    return output, 200, {'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename=report.csv'}

# ---------- New Routes for Sidebar Navigation ----------
@app.route('/dashboard')
def dashboard():
    return render_template('index.html')

@app.route('/new-assessment')
def new_assessment():
    return render_template('index.html')

@app.route('/history')
def history_page():
    return render_template('index.html')

@app.route('/reports')
def reports_page():
    return render_template('index.html')

@app.route('/settings')
def settings_page():
    return render_template('settings.html')

@app.route('/about')
def about_page():
    return render_template('about.html')

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)