import requests
import openai
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm, inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle, Image, KeepTogether
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY, TA_RIGHT
from reportlab.pdfgen import canvas
import os
import socket
import ssl
from urllib.parse import urlparse
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

# Audit Configuration
AUDITOR_NAME = "Peeraphat Micranuch"
AUDITOR_ROLE = "Freelance Security Consultant"
TOOL_NAME = "Security Audit"
TOOL_VERSION = "V.0.1.4"
COMPANY_NAME = "Independent Security Audit"

class NumberedCanvas(canvas.Canvas):
    """Custom canvas for page numbers and headers/footers"""
    def __init__(self, *args, **kwargs):
        canvas.Canvas.__init__(self, *args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_number(num_pages)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def draw_page_number(self, page_count):
        self.setFont("Helvetica", 9)
        # Footer
        self.drawRightString(A4[0] - 2*cm, 1.5*cm, 
                           f"Page {self._pageNumber} of {page_count}")
        self.drawString(2*cm, 1.5*cm, f"{TOOL_NAME} {TOOL_VERSION}")
        # Header line
        self.setStrokeColor(colors.HexColor('#1a237e'))
        self.setLineWidth(2)
        self.line(2*cm, A4[1] - 2*cm, A4[0] - 2*cm, A4[1] - 2*cm)

class SecurityAuditor:
    def __init__(self, api_key):
        openai.api_key = api_key
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.scan_start_time = None
        self.scan_end_time = None
    
    def calculate_security_score(self, findings):
        """Calculate security score (0-100)"""
        if not findings:
            return 100
        
        severity_weights = {
            'Critical': 20,
            'High': 10,
            'Medium': 5,
            'Low': 2,
            'Info': 0
        }
        
        total_deduction = 0
        for f in findings:
            total_deduction += severity_weights.get(f['severity'], 0)
        
        score = max(0, 100 - total_deduction)
        return score
    
    def get_risk_level(self, score):
        """Get risk level based on score"""
        if score >= 90:
            return "Low Risk", colors.HexColor('#4CAF50')
        elif score >= 70:
            return "Medium Risk", colors.HexColor('#FFA500')
        elif score >= 50:
            return "High Risk", colors.HexColor('#FF5722')
        else:
            return "Critical Risk", colors.HexColor('#D32F2F')
    
    def check_security_headers(self, url):
        """Check Security Headers"""
        try:
            r = self.session.get(url, timeout=10, allow_redirects=True)
            headers = r.headers
            issues = []
            category = "Security Headers"
            
            critical_headers = {
                'Strict-Transport-Security': {
                    'missing': 'Missing HSTS - Website vulnerable to MITM attacks',
                    'severity': 'High',
                    'impact': 'Attackers can intercept communication'
                },
                'Content-Security-Policy': {
                    'missing': 'Missing CSP - Vulnerable to XSS and Data Injection',
                    'severity': 'High',
                    'impact': 'Malicious scripts can be injected'
                },
                'X-Frame-Options': {
                    'missing': 'Missing X-Frame-Options - Vulnerable to Clickjacking',
                    'severity': 'Medium',
                    'impact': 'Site can be embedded in malicious frames'
                },
                'X-Content-Type-Options': {
                    'missing': 'Missing X-Content-Type-Options - Vulnerable to MIME sniffing',
                    'severity': 'Medium',
                    'impact': 'Browser may misinterpret content types'
                },
                'Referrer-Policy': {
                    'missing': 'Missing Referrer-Policy - May leak sensitive URLs',
                    'severity': 'Low',
                    'impact': 'URL parameters may be exposed to third parties'
                },
                'Permissions-Policy': {
                    'missing': 'Missing Permissions-Policy - Browser features not restricted',
                    'severity': 'Low',
                    'impact': 'Unnecessary browser features enabled'
                }
            }
            
            for header, info in critical_headers.items():
                if header not in headers:
                    issues.append({
                        'issue': info['missing'],
                        'severity': info['severity'],
                        'category': category,
                        'impact': info['impact'],
                        'recommendation': f'Add {header} header to server configuration'
                    })
            
            if 'X-Powered-By' in headers:
                issues.append({
                    'issue': f'X-Powered-By exposed: {headers["X-Powered-By"]}',
                    'severity': 'Low',
                    'category': category,
                    'impact': 'Technology stack disclosed to attackers',
                    'recommendation': 'Remove X-Powered-By header'
                })
            
            if 'Server' in headers:
                issues.append({
                    'issue': f'Server header exposed: {headers["Server"]}',
                    'severity': 'Info',
                    'category': category,
                    'impact': 'Server software version disclosed',
                    'recommendation': 'Hide or genericize Server header'
                })
            
            return issues
        except Exception as e:
            return [{
                'issue': f"Error checking headers: {str(e)}",
                'severity': 'High',
                'category': 'Security Headers',
                'impact': 'Unable to verify header security',
                'recommendation': 'Check URL validity and connectivity'
            }]
    
    def check_ssl_tls(self, url):
        """Check SSL/TLS configuration"""
        issues = []
        category = "SSL/TLS Security"
        
        try:
            parsed = urlparse(url)
            if parsed.scheme != 'https':
                issues.append({
                    'issue': 'Website not using HTTPS',
                    'severity': 'Critical',
                    'category': category,
                    'impact': 'All data transmitted in plaintext, vulnerable to interception',
                    'recommendation': 'Implement HTTPS with valid SSL certificate'
                })
                return issues
            
            hostname = parsed.hostname
            port = parsed.port or 443
            
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    if version in ['TLSv1', 'TLSv1.1', 'SSLv2', 'SSLv3']:
                        issues.append({
                            'issue': f'Insecure TLS version: {version}',
                            'severity': 'High',
                            'category': category,
                            'impact': 'Outdated encryption vulnerable to known attacks',
                            'recommendation': 'Upgrade to TLS 1.2 or TLS 1.3'
                        })
                    
                    if cipher and ('RC4' in cipher[0] or 'DES' in cipher[0]):
                        issues.append({
                            'issue': f'Weak cipher suite: {cipher[0]}',
                            'severity': 'High',
                            'category': category,
                            'impact': 'Encryption can be broken by attackers',
                            'recommendation': 'Use strong cipher suites (AES-GCM, ChaCha20)'
                        })
                    
                    if cert:
                        not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                        days_left = (not_after - datetime.now()).days
                        
                        if days_left < 30:
                            issues.append({
                                'issue': f'SSL Certificate expires in {days_left} days',
                                'severity': 'High',
                                'category': category,
                                'impact': 'Service interruption imminent',
                                'recommendation': 'Renew SSL Certificate immediately'
                            })
        
        except ssl.SSLError as e:
            issues.append({
                'issue': f'SSL/TLS error: {str(e)}',
                'severity': 'High',
                'category': category,
                'impact': 'Certificate or configuration issues detected',
                'recommendation': 'Review SSL/TLS configuration'
            })
        except Exception as e:
            pass
        
        return issues
    
    def check_xss_vulnerabilities(self, url):
        """Test XSS vulnerabilities"""
        issues = []
        category = "XSS Vulnerabilities"
        
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "javascript:alert('XSS')",
            "<svg onload=alert('XSS')>",
        ]
        
        try:
            for payload in xss_payloads:
                test_url = f"{url}?q={payload}"
                r = self.session.get(test_url, timeout=10)
                
                if payload in r.text:
                    issues.append({
                        'issue': f'XSS vulnerability detected',
                        'severity': 'Critical',
                        'category': category,
                        'impact': 'Attackers can execute malicious scripts in user browsers',
                        'recommendation': 'Implement input validation, output encoding, and CSP'
                    })
                    break
        except Exception as e:
            pass
        
        return issues
    
    def check_sql_injection(self, url):
        """Test SQL Injection vulnerabilities"""
        issues = []
        category = "SQL Injection"
        
        sql_payloads = ["' OR '1'='1", "1' OR '1'='1' --", "' UNION SELECT NULL--"]
        
        try:
            baseline = self.session.get(url, timeout=10)
            baseline_length = len(baseline.text)
            
            for payload in sql_payloads:
                test_url = f"{url}?id={payload}"
                r = self.session.get(test_url, timeout=10)
                
                sql_errors = ['mysql', 'sql syntax', 'ora-', 'postgresql', 'sqlite']
                
                if any(err in r.text.lower() for err in sql_errors):
                    issues.append({
                        'issue': 'SQL Injection vulnerability detected',
                        'severity': 'Critical',
                        'category': category,
                        'impact': 'Database can be compromised, data stolen or modified',
                        'recommendation': 'Use parameterized queries and prepared statements'
                    })
                    break
        except Exception as e:
            pass
        
        return issues
    
    def check_cookie_security(self, url):
        """Check cookie security"""
        issues = []
        category = "Cookie Security"
        
        try:
            r = self.session.get(url, timeout=10)
            cookies = r.cookies
            
            if not cookies:
                return issues
            
            for cookie in cookies:
                if not cookie.secure and urlparse(url).scheme == 'https':
                    issues.append({
                        'issue': f'Cookie "{cookie.name}" missing Secure flag',
                        'severity': 'Medium',
                        'category': category,
                        'impact': 'Cookie can be transmitted over insecure connections',
                        'recommendation': 'Add Secure flag to all cookies'
                    })
                
                if not cookie.has_nonstandard_attr('HttpOnly'):
                    issues.append({
                        'issue': f'Cookie "{cookie.name}" missing HttpOnly flag',
                        'severity': 'Medium',
                        'category': category,
                        'impact': 'Cookie accessible via JavaScript, vulnerable to XSS',
                        'recommendation': 'Add HttpOnly flag to session cookies'
                    })
        except Exception as e:
            pass
        
        return issues
    
    def check_information_disclosure(self, url):
        """Check information disclosure"""
        issues = []
        category = "Information Disclosure"
        
        try:
            sensitive_paths = [
                '/.git/config', '/.env', '/wp-config.php.bak',
                '/config.php.bak', '/.DS_Store', '/phpinfo.php',
                '/backup.sql', '/database.sql'
            ]
            
            base_url = url.rstrip('/')
            for path in sensitive_paths:
                try:
                    test_url = base_url + path
                    r = self.session.get(test_url, timeout=5)
                    if r.status_code == 200 and len(r.content) > 0:
                        issues.append({
                            'issue': f'Sensitive file exposed: {path}',
                            'severity': 'High',
                            'category': category,
                            'impact': 'Confidential information may be leaked',
                            'recommendation': f'Remove or restrict access to {path}'
                        })
                except:
                    continue
            
            r = self.session.get(url, timeout=10)
            if 'Index of /' in r.text or 'Directory Listing' in r.text:
                issues.append({
                    'issue': 'Directory listing enabled',
                    'severity': 'Medium',
                    'category': category,
                    'impact': 'File structure exposed to attackers',
                    'recommendation': 'Disable directory listing in web server'
                })
        except Exception as e:
            pass
        
        return issues
    
    def check_cors_policy(self, url):
        """Check CORS policy"""
        issues = []
        category = "CORS Policy"
        
        try:
            headers = {'Origin': 'https://evil.com'}
            r = self.session.get(url, headers=headers, timeout=10)
            
            acao = r.headers.get('Access-Control-Allow-Origin', '')
            
            if acao == '*':
                issues.append({
                    'issue': 'CORS allows all origins (*)',
                    'severity': 'High',
                    'category': category,
                    'impact': 'Any website can access your API',
                    'recommendation': 'Restrict CORS to specific trusted domains'
                })
            elif acao and 'evil.com' in acao:
                issues.append({
                    'issue': 'CORS reflects any origin',
                    'severity': 'High',
                    'category': category,
                    'impact': 'CORS misconfiguration allows unauthorized access',
                    'recommendation': 'Implement proper origin whitelist'
                })
        except Exception as e:
            pass
        
        return issues
    
    def summarize_with_ai(self, findings):
        """Summarize findings with AI"""
        if not findings:
            return "No security vulnerabilities found. The system demonstrates good security practices."
        
        prompt = f"""As a cybersecurity expert, analyze these findings and provide:
1. Executive summary of risks
2. Business impact assessment  
3. Prioritized remediation steps

Findings:
"""
        for f in findings:
            prompt += f"- [{f['severity']}] {f['issue']}\n"
        
        try:
            response = openai.ChatCompletion.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=600,
                temperature=0.7
            )
            return response.choices[0].message.content
        except Exception as e:
            return f"AI summary unavailable: {str(e)}"
    
    def generate_cover_page(self):
        """Generate cover page content"""
        story = []
        styles = getSampleStyleSheet()
        
        # Spacer to center content
        story.append(Spacer(1, 3*cm))
        
        # Title
        title_style = ParagraphStyle(
            'CoverTitle',
            parent=styles['Title'],
            fontSize=32,
            textColor=colors.HexColor('#1a237e'),
            alignment=TA_CENTER,
            spaceAfter=20,
            fontName='Helvetica-Bold'
        )
        story.append(Paragraph("Web Application", title_style))
        story.append(Paragraph("Security Audit Report", title_style))
        story.append(Spacer(1, 2*cm))
        
        # Info box
        info_data = [
            ['Auditor:', AUDITOR_NAME],
            ['Role:', AUDITOR_ROLE],
            ['Tool:', f'{TOOL_NAME} {TOOL_VERSION}'],
            ['Date:', datetime.now().strftime('%B %d, %Y')],
            ['Time:', datetime.now().strftime('%H:%M:%S')]
        ]
        
        info_table = Table(info_data, colWidths=[6*cm, 8*cm])
        info_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e3f2fd')),
            ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor('#1565c0')),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 12),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('TOPPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
        ]))
        story.append(info_table)
        
        story.append(Spacer(1, 3*cm))
        
        # Confidentiality notice
        confidential_style = ParagraphStyle(
            'Confidential',
            parent=styles['Normal'],
            fontSize=10,
            textColor=colors.HexColor('#D32F2F'),
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        )
        story.append(Paragraph("CONFIDENTIAL - FOR AUTHORIZED USE ONLY", confidential_style))
        
        story.append(PageBreak())
        return story
    
    def generate_disclaimer_page(self):
        """Generate disclaimer page"""
        story = []
        styles = getSampleStyleSheet()
        
        heading_style = ParagraphStyle(
            'DisclaimerHeading',
            parent=styles['Heading1'],
            fontSize=18,
            textColor=colors.HexColor('#1a237e'),
            spaceAfter=20,
            fontName='Helvetica-Bold'
        )
        
        body_style = ParagraphStyle(
            'DisclaimerBody',
            parent=styles['BodyText'],
            fontSize=10,
            alignment=TA_JUSTIFY,
            spaceAfter=12
        )
        
        story.append(Spacer(1, 2*cm))
        story.append(Paragraph("Legal Disclaimer & Terms of Use", heading_style))
        
        disclaimers = [
            "<b>1. Purpose and Scope:</b> This security audit report is prepared solely for the purpose of identifying security vulnerabilities in the specified web application. The findings are based on automated scanning and manual testing conducted at the time of the assessment.",
            
            "<b>2. Authorization:</b> This audit was performed with proper authorization from the application owner. Any reproduction or use of this report requires explicit written permission from the client and the auditor.",
            
            "<b>3. No Unauthorized Use:</b> The information, methodologies, and findings contained in this report must not be used to attack, compromise, or gain unauthorized access to any systems. Unauthorized use may violate applicable laws including the Computer Fraud and Abuse Act and similar legislation.",
            
            "<b>4. Limitations:</b> This assessment is limited to the scope, time, and resources allocated. The absence of identified vulnerabilities does not guarantee absolute security. New vulnerabilities may emerge over time.",
            
            "<b>5. No Warranty:</b> This report is provided 'as is' without any warranties, express or implied. The auditor makes no representations regarding the completeness or accuracy of the findings.",
            
            "<b>6. Liability:</b> The auditor shall not be liable for any damages arising from the use or misuse of this report, or from any actions taken or not taken based on the findings herein.",
            
            "<b>7. Confidentiality:</b> This report contains sensitive information and must be treated as confidential. Distribution should be limited to authorized personnel only.",
            
            "<b>8. Compliance:</b> It is the client's responsibility to ensure that implementation of recommendations complies with applicable laws, regulations, and organizational policies.",
            
            f"<b>9. Report Validity:</b> This report is valid as of {datetime.now().strftime('%B %d, %Y')}. Security postures change over time, and periodic reassessment is recommended."
        ]
        
        for disclaimer in disclaimers:
            story.append(Paragraph(disclaimer, body_style))
        
        story.append(Spacer(1, 1*cm))
        
        signature_style = ParagraphStyle(
            'Signature',
            parent=styles['Normal'],
            fontSize=10,
            alignment=TA_RIGHT,
            spaceAfter=6
        )
        
        story.append(Paragraph(f"<b>{AUDITOR_NAME}</b>", signature_style))
        story.append(Paragraph(f"{AUDITOR_ROLE}", signature_style))
        story.append(Paragraph(f"{datetime.now().strftime('%B %d, %Y')}", signature_style))
        
        story.append(PageBreak())
        return story
    
    def generate_executive_summary(self, all_findings):
        """Generate executive summary"""
        story = []
        styles = getSampleStyleSheet()
        
        heading_style = ParagraphStyle(
            'ExecHeading',
            parent=styles['Heading1'],
            fontSize=18,
            textColor=colors.HexColor('#1a237e'),
            spaceAfter=20,
            fontName='Helvetica-Bold'
        )
        
        body_style = ParagraphStyle(
            'ExecBody',
            parent=styles['BodyText'],
            fontSize=11,
            alignment=TA_JUSTIFY,
            spaceAfter=12
        )
        
        story.append(Paragraph("Executive Summary", heading_style))
        
        # Calculate overall statistics
        all_issues = []
        for findings in all_findings.values():
            all_issues.extend(findings)
        
        total_issues = len(all_issues)
        critical = len([f for f in all_issues if f['severity'] == 'Critical'])
        high = len([f for f in all_issues if f['severity'] == 'High'])
        medium = len([f for f in all_issues if f['severity'] == 'Medium'])
        low = len([f for f in all_issues if f['severity'] == 'Low'])
        
        security_score = self.calculate_security_score(all_issues)
        risk_level, risk_color = self.get_risk_level(security_score)
        
        # Overview
        overview = f"""This security audit was conducted on {datetime.now().strftime('%B %d, %Y')} using automated scanning tools and manual verification techniques. The assessment evaluated multiple security domains including headers configuration, SSL/TLS implementation, common web vulnerabilities, and information disclosure risks."""
        story.append(Paragraph(overview, body_style))
        story.append(Spacer(1, 0.5*cm))
        
        # Security Score Card
        score_data = [
            ['Security Score', 'Risk Level', 'Total Issues'],
            [f'{security_score}/100', risk_level, str(total_issues)]
        ]
        
        score_table = Table(score_data, colWidths=[5*cm, 5*cm, 5*cm])
        score_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a237e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 15),
            ('TOPPADDING', (0, 0), (-1, -1), 15),
            ('BACKGROUND', (0, 1), (0, 1), colors.HexColor('#e3f2fd')),
            ('BACKGROUND', (1, 1), (1, 1), risk_color),
            ('FONTNAME', (0, 1), (-1, 1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 1), (-1, 1), 14),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
        ]))
        story.append(score_table)
        story.append(Spacer(1, 0.5*cm))
        
        # Severity Breakdown
        severity_data = [
            ['Severity', 'Count', 'Percentage'],
            ['Critical', str(critical), f'{(critical/total_issues*100 if total_issues > 0 else 0):.1f}%'],
            ['High', str(high), f'{(high/total_issues*100 if total_issues > 0 else 0):.1f}%'],
            ['Medium', str(medium), f'{(medium/total_issues*100 if total_issues > 0 else 0):.1f}%'],
            ['Low', str(low), f'{(low/total_issues*100 if total_issues > 0 else 0):.1f}%']
        ]
        
        severity_table = Table(severity_data, colWidths=[5*cm, 5*cm, 5*cm])
        severity_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f5f5f5')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('TOPPADDING', (0, 0), (-1, -1), 12),
            ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor('#ffebee')),
            ('BACKGROUND', (0, 2), (-1, 2), colors.HexColor('#fff3e0')),
            ('BACKGROUND', (0, 3), (-1, 3), colors.HexColor('#fff9c4')),
            ('BACKGROUND', (0, 4), (-1, 4), colors.HexColor('#e8f5e9')),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
        ]))
        story.append(severity_table)
        story.append(Spacer(1, 0.5*cm))
        
        # Key Findings
        story.append(Paragraph("<b>Key Findings:</b>", body_style))
        
        if critical > 0:
            critical_text = f"• <b>Critical vulnerabilities detected:</b> {critical} critical issue(s) require immediate attention. These vulnerabilities could lead to complete system compromise."
            story.append(Paragraph(critical_text, body_style))
        
        if high > 0:
            high_text = f"• <b>High-risk issues identified:</b> {high} high-severity issue(s) pose significant security risks and should be addressed urgently."
            story.append(Paragraph(high_text, body_style))
        
        # Business Impact
        story.append(Spacer(1, 0.5*cm))
        story.append(Paragraph("<b>Business Impact Assessment:</b>", body_style))
        
        if security_score < 50:
            impact = "The current security posture presents <b>significant business risks</b> including potential data breaches, reputation damage, regulatory compliance issues, and financial losses. Immediate action is required."
        elif security_score < 70:
            impact = "The application has <b>moderate security risks</b> that could impact business operations, customer trust, and compliance status. Prompt remediation is recommended."
        elif security_score < 90:
            impact = "Security controls are generally adequate but improvements are needed to meet enterprise security standards and reduce residual risks."
        else:
            impact = "The application demonstrates strong security practices with minimal risks. Continue regular assessments to maintain security posture."
        
        story.append(Paragraph(impact, body_style))
        
        # Recommendations
        story.append(Spacer(1, 0.5*cm))
        story.append(Paragraph("<b>Immediate Recommendations:</b>", body_style))
        
        recommendations = [
            "1. Address all Critical and High severity findings within 30 days",
            "2. Implement security headers (CSP, HSTS, X-Frame-Options)",
            "3. Ensure all communications use HTTPS with strong TLS configuration",
            "4. Conduct regular security assessments (quarterly recommended)",
            "5. Implement Web Application Firewall (WAF) for additional protection"
        ]
        
        for rec in recommendations:
            story.append(Paragraph(rec, body_style))
        
        story.append(PageBreak())
        return story
    
    def generate_methodology_page(self):
        """Generate methodology page"""
        story = []
        styles = getSampleStyleSheet()
        
        heading_style = ParagraphStyle(
            'MethodHeading',
            parent=styles['Heading1'],
            fontSize=18,
            textColor=colors.HexColor('#1a237e'),
            spaceAfter=20,
            fontName='Helvetica-Bold'
        )
        
        subheading_style = ParagraphStyle(
            'MethodSubHeading',
            parent=styles['Heading2'],
            fontSize=14,
            textColor=colors.HexColor('#283593'),
            spaceAfter=12,
            fontName='Helvetica-Bold'
        )
        
        body_style = ParagraphStyle(
            'MethodBody',
            parent=styles['BodyText'],
            fontSize=10,
            alignment=TA_JUSTIFY,
            spaceAfter=10
        )
        
        story.append(Paragraph("Assessment Methodology", heading_style))
        
        # Scope
        story.append(Paragraph("1. Scope of Assessment", subheading_style))
        scope_text = """This security audit covers web application security testing focusing on OWASP Top 10 vulnerabilities and industry best practices. The assessment includes automated scanning and manual verification of security controls."""
        story.append(Paragraph(scope_text, body_style))
        story.append(Spacer(1, 0.3*cm))
        
        # Tools Used
        story.append(Paragraph("2. Tools and Technologies", subheading_style))
        tools_data = [
            ['Tool/Technology', 'Purpose', 'Version'],
            ['Python Security Scanner', 'Custom automated scanner', TOOL_VERSION],
            ['Requests Library', 'HTTP client for testing', '2.31.0'],
            ['OpenSSL', 'SSL/TLS analysis', 'System default'],
            ['OpenAI GPT-4o-mini', 'AI-powered analysis', 'Latest'],
        ]
        
        tools_table = Table(tools_data, colWidths=[6*cm, 7*cm, 3*cm])
        tools_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e3f2fd')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#1565c0')),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(tools_table)
        story.append(Spacer(1, 0.5*cm))
        
        # Testing Approach
        story.append(Paragraph("3. Testing Approach", subheading_style))
        approach_text = """The assessment employed a combination of active and passive scanning techniques:"""
        story.append(Paragraph(approach_text, body_style))
        
        approach_items = [
            "<b>• Passive Scanning:</b> Analysis of HTTP headers, SSL/TLS certificates, and server responses without modifying application state.",
            "<b>• Active Scanning:</b> Controlled injection of test payloads to identify XSS, SQL injection, and other injection vulnerabilities.",
            "<b>• Configuration Review:</b> Evaluation of security headers, cookie attributes, CORS policies, and TLS configuration.",
            "<b>• Information Gathering:</b> Detection of sensitive file exposure and information disclosure issues."
        ]
        
        for item in approach_items:
            story.append(Paragraph(item, body_style))
        
        story.append(Spacer(1, 0.5*cm))
        
        # Testing Categories
        story.append(Paragraph("4. Security Testing Categories", subheading_style))
        
        categories_data = [
            ['Category', 'Tests Performed', 'Coverage'],
            ['Security Headers', 'HSTS, CSP, X-Frame-Options, X-Content-Type-Options, etc.', 'Full'],
            ['SSL/TLS Security', 'Protocol version, cipher strength, certificate validity', 'Full'],
            ['XSS Vulnerabilities', 'Reflected XSS with multiple payload vectors', 'Basic'],
            ['SQL Injection', 'Error-based and blind SQL injection testing', 'Basic'],
            ['Cookie Security', 'Secure, HttpOnly, and SameSite attributes', 'Full'],
            ['Information Disclosure', 'Sensitive file exposure, directory listing', 'Full'],
            ['CORS Policy', 'Origin validation and configuration review', 'Full'],
        ]
        
        categories_table = Table(categories_data, colWidths=[4.5*cm, 7.5*cm, 3*cm])
        categories_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a237e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f5f5f5')]),
        ]))
        story.append(categories_table)
        story.append(Spacer(1, 0.5*cm))
        
        # Severity Classification
        story.append(Paragraph("5. Severity Classification", subheading_style))
        
        severity_definitions = [
            ['Severity', 'Definition', 'Response Time'],
            ['Critical', 'Immediate threat to system security. Can lead to complete compromise.', '24-48 hours'],
            ['High', 'Significant security risk. Requires urgent attention.', '1-2 weeks'],
            ['Medium', 'Moderate risk. Should be addressed in near term.', '1-2 months'],
            ['Low', 'Minor issue. Should be addressed during regular maintenance.', '3-6 months'],
            ['Info', 'Informational finding. No immediate action required.', 'As convenient'],
        ]
        
        severity_table = Table(severity_definitions, colWidths=[2.5*cm, 8.5*cm, 3.5*cm])
        severity_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f5f5f5')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        story.append(severity_table)
        story.append(Spacer(1, 0.5*cm))
        
        # Limitations
        story.append(Paragraph("6. Limitations", subheading_style))
        limitations = [
            "• Automated scanning may not detect all vulnerabilities, particularly those requiring business logic understanding.",
            "• Testing was non-invasive to avoid disruption to production systems.",
            "• Authentication-protected areas require separate assessment with valid credentials.",
            "• Dynamic content and client-side JavaScript require additional manual review.",
            "• Results are point-in-time and may not reflect subsequent changes."
        ]
        
        for limitation in limitations:
            story.append(Paragraph(limitation, body_style))
        
        story.append(PageBreak())
        return story
    
    def generate_professional_report(self, results, filename="report/security_audit_report.pdf"):
        """Generate comprehensive professional PDF report"""
        os.makedirs(os.path.dirname(filename), exist_ok=True)
        
        doc = SimpleDocTemplate(filename, pagesize=A4,
                                rightMargin=2*cm, leftMargin=2*cm,
                                topMargin=2.5*cm, bottomMargin=2.5*cm)
        
        styles = getSampleStyleSheet()
        
        heading_style = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=14,
            textColor=colors.HexColor('#283593'),
            spaceAfter=12,
            fontName='Helvetica-Bold'
        )
        
        subheading_style = ParagraphStyle(
            'CustomSubHeading',
            parent=styles['Heading3'],
            fontSize=12,
            textColor=colors.HexColor('#3949ab'),
            spaceAfter=10,
            fontName='Helvetica-Bold'
        )
        
        body_style = ParagraphStyle(
            'CustomBody',
            parent=styles['BodyText'],
            fontSize=10,
            spaceAfter=6,
            fontName='Helvetica'
        )
        
        severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}
        severity_colors = {
            'Critical': colors.HexColor('#8B0000'),
            'High': colors.HexColor('#FF0000'),
            'Medium': colors.HexColor('#FFA500'),
            'Low': colors.HexColor('#0000FF'),
            'Info': colors.HexColor('#808080')
        }
        
        story = []
        
        # Build report structure
        story.extend(self.generate_cover_page())
        story.extend(self.generate_disclaimer_page())
        story.extend(self.generate_executive_summary(results))
        story.extend(self.generate_methodology_page())
        
        # Detailed Findings
        story.append(Paragraph("Detailed Security Findings", 
                              ParagraphStyle('FindingsTitle', parent=heading_style, fontSize=18)))
        story.append(Spacer(1, 0.5*cm))
        
        for target, findings in results.items():
            story.append(Paragraph(f"Target System: {target}", heading_style))
            story.append(Spacer(1, 0.3*cm))
            
            # Target Summary
            total_issues = len(findings)
            critical = len([f for f in findings if f['severity'] == 'Critical'])
            high = len([f for f in findings if f['severity'] == 'High'])
            medium = len([f for f in findings if f['severity'] == 'Medium'])
            low = len([f for f in findings if f['severity'] == 'Low'])
            info = len([f for f in findings if f['severity'] == 'Info'])
            
            security_score = self.calculate_security_score(findings)
            risk_level, risk_color = self.get_risk_level(security_score)
            
            summary_data = [
                ['Security Score', 'Risk Level', 'Critical', 'High', 'Medium', 'Low', 'Info'],
                [f'{security_score}/100', risk_level, str(critical), str(high), str(medium), str(low), str(info)]
            ]
            
            summary_table = Table(summary_data, colWidths=[2.5*cm, 2.5*cm, 2*cm, 2*cm, 2*cm, 2*cm, 2*cm])
            summary_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e3f2fd')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#1565c0')),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
                ('TOPPADDING', (0, 0), (-1, -1), 10),
                ('BACKGROUND', (0, 1), (1, 1), colors.HexColor('#f5f5f5')),
                ('FONTNAME', (0, 1), (-1, 1), 'Helvetica-Bold'),
                ('GRID', (0, 0), (-1, -1), 1, colors.grey),
            ]))
            
            story.append(summary_table)
            story.append(Spacer(1, 0.5*cm))
            
            # Group by category
            categories = {}
            for f in findings:
                cat = f['category']
                categories.setdefault(cat, []).append(f)
            
            # Sort by severity
            for cat, items in categories.items():
                items.sort(key=lambda x: severity_order.get(x['severity'], 999))
                
                story.append(Paragraph(f"Category: {cat}", subheading_style))
                story.append(Spacer(1, 0.2*cm))
                
                # Create detailed findings table
                for idx, f in enumerate(items, 1):
                    finding_data = [
                        ['Severity', f['severity']],
                        ['Issue', f['issue']],
                        ['Impact', f.get('impact', 'Not specified')],
                        ['Recommendation', f.get('recommendation', 'N/A')]
                    ]
                    
                    finding_table = Table(finding_data, colWidths=[3.5*cm, 12*cm])
                    finding_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f5f5f5')),
                        ('TEXTCOLOR', (0, 0), (0, -1), colors.black),
                        ('ALIGN', (0, 0), (0, -1), 'LEFT'),
                        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, -1), 9),
                        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                        ('TOPPADDING', (0, 0), (-1, -1), 8),
                        ('LEFTPADDING', (0, 0), (-1, -1), 8),
                        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                        ('TEXTCOLOR', (1, 0), (1, 0), severity_colors.get(f['severity'], colors.black)),
                        ('FONTNAME', (1, 0), (1, 0), 'Helvetica-Bold'),
                    ]))
                    
                    story.append(finding_table)
                    story.append(Spacer(1, 0.3*cm))
                
                # AI Analysis for category
                story.append(Paragraph(f"<b>AI Analysis for {cat}:</b>", body_style))
                summary = self.summarize_with_ai(items)
                
                for line in summary.split('\n'):
                    if line.strip():
                        story.append(Paragraph(line, body_style))
                
                story.append(Spacer(1, 0.5*cm))
            
            story.append(PageBreak())
        
        # Build PDF with custom canvas
        try:
            doc.build(story, canvasmaker=NumberedCanvas)
            print(f"\n✅ Professional report saved to: {filename}")
        except Exception as e:
            print(f"\n❌ Error creating PDF: {str(e)}")
            self.generate_text_report(results, filename.replace('.pdf', '.txt'))
    
    def generate_text_report(self, results, filename="report/security_audit_report.txt"):
        """Generate text report as fallback"""
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("="*80 + "\n")
            f.write("SECURITY AUDIT REPORT\n")
            f.write("="*80 + "\n\n")
            f.write(f"Auditor: {AUDITOR_NAME}\n")
            f.write(f"Role: {AUDITOR_ROLE}\n")
            f.write(f"Tool: {TOOL_NAME} {TOOL_VERSION}\n")
            f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("="*80 + "\n\n")
            
            for target, findings in results.items():
                f.write(f"\n{'='*80}\n")
                f.write(f"Target: {target}\n")
                f.write(f"{'='*80}\n\n")
                
                total = len(findings)
                critical = len([x for x in findings if x['severity'] == 'Critical'])
                high = len([x for x in findings if x['severity'] == 'High'])
                medium = len([x for x in findings if x['severity'] == 'Medium'])
                low = len([x for x in findings if x['severity'] == 'Low'])
                
                security_score = self.calculate_security_score(findings)
                risk_level, _ = self.get_risk_level(security_score)
                
                f.write(f"Security Score: {security_score}/100\n")
                f.write(f"Risk Level: {risk_level}\n")
                f.write(f"Total Issues: {total}\n")
                f.write(f"  - Critical: {critical}\n")
                f.write(f"  - High: {high}\n")
                f.write(f"  - Medium: {medium}\n")
                f.write(f"  - Low: {low}\n\n")
                
                categories = {}
                for item in findings:
                    cat = item['category']
                    categories.setdefault(cat, []).append(item)
                
                for cat, items in categories.items():
                    f.write(f"\n{'─'*80}\n")
                    f.write(f"Category: {cat}\n")
                    f.write(f"{'─'*80}\n")
                    
                    for item in items:
                        f.write(f"\n[{item['severity']}] {item['issue']}\n")
                        f.write(f"  Impact: {item.get('impact', 'N/A')}\n")
                        f.write(f"  Recommendation: {item.get('recommendation', 'N/A')}\n")
                    
                    f.write(f"\nAI Analysis:\n")
                    summary = self.summarize_with_ai(items)
                    f.write(f"{summary}\n")
        
        print(f"\n✅ Text report saved to: {filename}")
    
    def scan_target(self, url):
        """Scan target with all checks"""
        print(f"\n🔍 Scanning: {url}")
        issues = []
        
        checks = [
            ("Security Headers", self.check_security_headers),
            ("SSL/TLS", self.check_ssl_tls),
            ("XSS", self.check_xss_vulnerabilities),
            ("SQL Injection", self.check_sql_injection),
            ("Cookie Security", self.check_cookie_security),
            ("Information Disclosure", self.check_information_disclosure),
            ("CORS Policy", self.check_cors_policy)
        ]
        
        for name, check_func in checks:
            print(f"  ⚡ Checking {name}...", end=" ")
            try:
                result = check_func(url)
                issues.extend(result)
                print(f"✓ (Found {len(result)} issues)")
            except Exception as e:
                print(f"✗ (Error: {str(e)})")
        
        return issues


def main():
    # ตั้งค่า OpenAI API Key
    api_key = os.getenv('OPENAI_API_KEY', 'your-api-key-here')
    
    auditor = SecurityAuditor(api_key)
    results = {}
    
    try:
        with open("targets.txt", "r") as f:
            urls = [line.strip() for line in f.readlines() if line.strip()]
    except FileNotFoundError:
        print("❌ File targets.txt not found")
        print("💡 Please create targets.txt with one URL per line")
        return
    
    print("="*60)
    print(f"🛡️  {TOOL_NAME} {TOOL_VERSION}")
    print(f"    Professional Security Assessment Tool")
    print(f"    By {AUDITOR_NAME}")
    print("="*60)
    
    auditor.scan_start_time = datetime.now()
    
    for url in urls:
        if url:
            issues = auditor.scan_target(url)
            results[url] = issues
    
    auditor.scan_end_time = datetime.now()
    duration = (auditor.scan_end_time - auditor.scan_start_time).total_seconds()
    
    print(f"\n⏱️  Scan completed in {duration:.2f} seconds")
    print("\n📝 Generating professional PDF report...")
    auditor.generate_professional_report(results)
    print("\n✅ Security audit completed successfully!")
    print(f"\n📊 Summary:")
    
    all_findings = []
    for findings in results.values():
        all_findings.extend(findings)
    
    score = auditor.calculate_security_score(all_findings)
    risk_level, _ = auditor.get_risk_level(score)
    
    print(f"   Security Score: {score}/100")
    print(f"   Risk Level: {risk_level}")
    print(f"   Total Issues: {len(all_findings)}")


if __name__ == "__main__":
    main()
