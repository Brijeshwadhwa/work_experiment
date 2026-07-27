// CyberScan Terminal - Enterprise Frontend
(function() {
    'use strict';

    // ---- State ----
    let currentResults = null;
    let scanId = null;
    const statusEl = document.getElementById('statusText');
    const progressFill = document.getElementById('progressFill');
    const progressPercent = document.getElementById('progressPercent');
    const resultsContainer = document.getElementById('resultsContainer');
    const targetInput = document.getElementById('targetUrl');
    const scanBtn = document.getElementById('scanBtn');
    const quickBtn = document.getElementById('quickBtn');
    const simulateBtn = document.getElementById('simulateBtn');
    const scanLog = document.getElementById('scanLog');

    // ---- DOM utils ----
    function $(id) {
        return document.getElementById(id);
    }

    // ---- Update Status ----
    function updateStatus(text, progress, stage = '') {
        if (statusEl) {
            statusEl.innerHTML = '<i class="fas fa-sync fa-spin"></i> ' + text;
        }
        if (progressFill) {
            progressFill.style.width = progress + '%';
        }
        if (progressPercent) {
            progressPercent.textContent = progress + '%';
        }
        if (scanLog && stage) {
            const entry = document.createElement('div');
            entry.className = 'log-entry';
            entry.textContent = '[' + new Date().toLocaleTimeString() + '] ' + stage;
            scanLog.appendChild(entry);
            scanLog.scrollTop = scanLog.scrollHeight;
        }
    }

    // ---- Safe JSON fetch ----
    async function safeFetch(url, options) {
        const response = await fetch(url, options);
        const contentType = response.headers.get('content-type');
        if (!contentType || !contentType.includes('application/json')) {
            const text = await response.text();
            throw new Error('Server returned HTML instead of JSON. Check your Flask routes.');
        }
        return response.json();
    }

    // ---- Scan execution ----
    async function doScan(type, simulate) {
        const url = targetInput.value.trim();
        if (!url) {
            alert('Please enter a valid URL.');
            return;
        }

        resultsContainer.style.display = 'block';
        if (scanLog) scanLog.innerHTML = '';
        updateStatus('Initializing...', 0, 'Initializing scan engine');

        const endpoint = type === 'quick' ? '/api/scan/quick' : '/api/scan';
        const payload = { url: url };
        if (simulate) payload.simulation = true;

        const stages = [
            'Resolving DNS',
            'Checking SSL',
            'Fingerprinting Server',
            'Enumerating Technologies',
            'Checking Headers',
            'Scanning Ports',
            'Testing Vulnerabilities',
            'Mapping OWASP',
            'Calculating Risk',
            'Generating Report'
        ];

        let progress = 5;
        let stageIndex = 0;
        const interval = setInterval(function() {
            if (stageIndex < stages.length) {
                progress += 8;
                updateStatus(stages[stageIndex], Math.min(progress, 90), stages[stageIndex]);
                stageIndex++;
            }
        }, 1200);

        try {
            const data = await safeFetch(endpoint, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });

            clearInterval(interval);

            if (data.error) {
                updateStatus('Error: ' + data.error, 100, 'Scan failed');
                return;
            }

            updateStatus('Scan complete!', 100, 'Finished');
            currentResults = data.results;
            if (data.results && data.results.scan_id) {
                scanId = data.results.scan_id;
            }
            displayResults(data.results);
            loadHistory();

            // Show export button
            const exportBtn = document.querySelector('.export-dropdown button');
            if (exportBtn) exportBtn.style.display = 'inline-block';

        } catch (e) {
            clearInterval(interval);
            updateStatus('Error: ' + e.message, 100, 'Error');
            console.error('Scan error:', e);
        }
    }

    // ---- Display Results ----
    function displayResults(results) {
        // Risk Score
        const score = results.risk_score || 0;
        const scoreEl = $('riskScore');
        if (scoreEl) {
            scoreEl.textContent = score;
            var color = score < 30 ? '#22C55E' : score < 60 ? '#EAB308' : '#EF4444';
            scoreEl.style.color = color;
        }

        // KPI summary
        const vulns = results.vulnerabilities || [];
        var counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
        vulns.forEach(function(v) {
            var s = v.severity || 'Low';
            if (counts[s] !== undefined) counts[s]++;
            else counts['Low']++;
        });

        var kpiTotal = $('kpiTotal');
        var kpiCritical = $('kpiCritical');
        var kpiHigh = $('kpiHigh');
        var kpiMedium = $('kpiMedium');
        var kpiLow = $('kpiLow');

        if (kpiTotal) kpiTotal.textContent = vulns.length;
        if (kpiCritical) kpiCritical.textContent = counts.Critical;
        if (kpiHigh) kpiHigh.textContent = counts.High;
        if (kpiMedium) kpiMedium.textContent = counts.Medium;
        if (kpiLow) kpiLow.textContent = counts.Low;

        // Headers
        const headers = results.security_headers || {};
        const hList = $('headersList');
        if (hList) {
            var headerHtml = Object.entries(headers).map(function(entry) {
                var k = entry[0];
                var v = entry[1];
                return '<div class="d-flex justify-content-between py-1 border-bottom border-secondary">' +
                    '<span>' + k + '</span>' +
                    '<span class="' + (v.present ? 'text-low' : 'text-critical') + '">' +
                    (v.present ? '✅' : '❌') + ' ' + v.value +
                    '</span></div>';
            }).join('');
            hList.innerHTML = headerHtml || 'No data';
        }

        // SSL
        const ssl = results.ssl || {};
        const sslEl = $('sslInfo');
        if (sslEl) {
            sslEl.innerHTML = ssl.valid ?
                '<span class="text-low">✅ Valid</span><br>Issuer: ' + (ssl.issuer?.organizationName || 'N/A') +
                '<br>Expires: ' + (ssl.expiry || 'N/A') :
                '<span class="text-critical">❌ Invalid / Error</span>';
        }

        // Ports
        const ports = results.open_ports || {};
        const portsEl = $('portsList');
        if (portsEl) {
            portsEl.textContent = ports.open_ports && ports.open_ports.length ?
                '⚠️ Open: ' + ports.open_ports.join(', ') :
                '✅ No common open ports';
        }

        // DNS
        const dns = results.dns || {};
        const dnsEl = $('dnsInfo');
        if (dnsEl) {
            var dnsHtml = Object.entries(dns).map(function(entry) {
                var k = entry[0];
                var v = entry[1];
                return '<strong>' + k + '</strong>: ' + (v.join(', ') || 'None');
            }).join('<br>');
            dnsEl.innerHTML = dnsHtml || 'No DNS records';
        }

        // Vulnerabilities list (expandable)
        const vList = $('vulnList');
        if (vList) {
            if (vulns.length) {
                var vulnHtml = vulns.map(function(v, idx) {
                    return '<div class="vuln-item">' +
                        '<div class="vuln-header" onclick="window.toggleVuln(' + idx + ')">' +
                        '<span><span class="severity-badge ' + (v.severity?.toLowerCase() || 'low') + '">' +
                        (v.severity || 'Low') + '</span> ' + v.type +
                        '</span><i class="fas fa-chevron-down"></i></div>' +
                        '<div class="vuln-body" id="vulnBody' + idx + '">' +
                        '<div class="detail-row"><span class="detail-label">Evidence</span><span class="detail-value">' +
                        (v.evidence || 'N/A') + '</span></div>' +
                        '<div class="detail-row"><span class="detail-label">Payload</span><span class="detail-value" style="font-family:monospace;">' +
                        (v.payload || 'N/A') + '</span></div>' +
                        '<div class="detail-row"><span class="detail-label">OWASP</span><span class="detail-value">' +
                        (results.owasp_mapping?.[v.type] || 'Uncategorized') + '</span></div>' +
                        '<div class="detail-row"><span class="detail-label">Recommendation</span><span class="detail-value">' +
                        (v.recommendation || 'Review and patch accordingly.') + '</span></div>' +
                        '</div></div>';
                }).join('');
                vList.innerHTML = vulnHtml;
            } else {
                vList.innerHTML = '<span class="text-low">No vulnerabilities found</span>';
            }
        }

        // Technology
        const tech = results.technology || {};
        const techEl = $('techInfo');
        if (techEl) {
            var techHtml = Object.entries(tech).map(function(entry) {
                var k = entry[0];
                var v = entry[1];
                return '<strong>' + k + '</strong>: ' + v;
            }).join('<br>');
            techEl.innerHTML = techHtml || 'Not detected';
        }

        // WAF
        const wafEl = $('wafInfo');
        if (wafEl) wafEl.textContent = results.waf || 'Unknown';

        // Robots
        const robots = results.robots || {};
        const robotsEl = $('robotsInfo');
        if (robotsEl) {
            robotsEl.innerHTML = robots.error ? robots.error :
                (robots.disallowed ? robots.disallowed.slice(0, 5).join('<br>') : 'No disallow rules');
        }

        // OWASP
        const owasp = results.owasp_mapping || {};
        const owaspEl = $('owaspInfo');
        if (owaspEl) {
            var owaspHtml = Object.entries(owasp).map(function(entry) {
                var k = entry[0];
                var v = entry[1];
                return '<div>' + k + ' → ' + v + '</div>';
            }).join('');
            owaspEl.innerHTML = owaspHtml || 'No mapping';
        }

        // Compliance
        const comp = results.compliance || {};
        const compEl = $('complianceInfo');
        if (compEl) {
            compEl.innerHTML = 'GDPR: ' + (comp.GDPR?.join(', ') || 'None') +
                '<br>SOC2: ' + (comp.SOC2?.join(', ') || 'None');
        }
    }

    // ---- Toggle Vulnerability ----
    window.toggleVuln = function(idx) {
        var body = document.getElementById('vulnBody' + idx);
        if (body) {
            body.classList.toggle('open');
        }
    };

    // ---- History ----
    async function loadHistory() {
        try {
            const data = await safeFetch('/api/history', { method: 'GET' });
            const tbody = $('historyList');
            if (!tbody) return;
            if (!data.length) {
                tbody.innerHTML = '<tr><td colspan="4" class="text-muted text-center">No scans yet</td></tr>';
                return;
            }
            var html = data.map(function(s) {
                var scoreClass = s.risk_score < 30 ? 'bg-success' : s.risk_score < 60 ? 'bg-warning' : 'bg-danger';
                return '<tr>' +
                    '<td><a href="#" class="text-primary" onclick="window.loadScan(' + s.id + ')">' + s.url + '</a></td>' +
                    '<td><span class="badge ' + scoreClass + '">' + s.risk_score + '</span></td>' +
                    '<td>' + new Date(s.timestamp).toLocaleString() + '</td>' +
                    '<td><button class="btn btn-sm btn-outline-primary" onclick="window.loadScan(' + s.id + ')"><i class="fas fa-eye"></i></button></td>' +
                    '</tr>';
            }).join('');
            tbody.innerHTML = html;
        } catch (e) {
            console.error('History load error:', e);
            var tbody = $('historyList');
            if (tbody) {
                tbody.innerHTML = '<tr><td colspan="4" class="text-danger text-center">Failed to load history</td></tr>';
            }
        }
    }

    window.loadScan = async function(id) {
        try {
            const results = await safeFetch('/api/history/' + id, { method: 'GET' });
            scanId = id;
            currentResults = results;
            resultsContainer.style.display = 'block';
            displayResults(results);
            resultsContainer.scrollIntoView({ behavior: 'smooth' });

            // Show export button
            var exportBtn = document.querySelector('.export-dropdown button');
            if (exportBtn) exportBtn.style.display = 'inline-block';

        } catch (e) {
            console.error('Load scan error:', e);
            alert('Failed to load scan: ' + e.message);
        }
    };

    // ---- Export Functions ----
    function exportFormat(format) {
        if (!scanId) {
            alert('No scan to export. Run a scan first.');
            return;
        }
        window.open('/export/' + format + '/' + scanId, '_blank');
    }

    // ---- Event Listeners ----
    if (scanBtn) scanBtn.addEventListener('click', function() { doScan('full', false); });
    if (quickBtn) quickBtn.addEventListener('click', function() { doScan('quick', false); });
    if (simulateBtn) simulateBtn.addEventListener('click', function() { doScan('full', true); });
    if (targetInput) {
        targetInput.addEventListener('keypress', function(e) {
            if (e.key === 'Enter') doScan('full', false);
        });
    }

    // Export dropdown items
    document.querySelectorAll('.export-dropdown .dropdown-menu a').forEach(function(el) {
        el.addEventListener('click', function(e) {
            e.preventDefault();
            var format = el.dataset.format;
            exportFormat(format);
        });
    });

    // Theme toggle
    var themeToggle = document.querySelector('.theme-toggle');
    if (themeToggle) {
        themeToggle.addEventListener('click', function() {
            document.body.classList.toggle('light-theme');
        });
    }

    // ---- Sidebar Navigation ----
    document.querySelectorAll('.sidebar-nav a').forEach(function(link) {
        link.addEventListener('click', function(e) {
            // Remove active class from all
            document.querySelectorAll('.sidebar-nav a').forEach(function(l) {
                l.classList.remove('active');
            });
            this.classList.add('active');

            // Update page title
            var titleMap = {
                'dashboard': 'Dashboard',
                'new-assessment': 'New Assessment',
                'history': 'History',
                'reports': 'Reports',
                'settings': 'Settings',
                'about': 'About'
            };
            var page = this.dataset.page;
            var titleEl = document.querySelector('.page-title');
            if (titleEl && titleMap[page]) {
                titleEl.textContent = titleMap[page];
            }

            // If it's a regular link (not hash), let it navigate
            // The server will render the appropriate page
        });
    });

    // ---- Clock ----
    function updateClock() {
        var now = new Date();
        var timeEl = document.querySelector('.topbar-right .time');
        if (timeEl) {
            timeEl.textContent = now.toLocaleTimeString('en-US', { hour12: false });
        }
    }
    setInterval(updateClock, 1000);
    updateClock();

    // ---- Init ----
    loadHistory();
    var exportBtn = document.querySelector('.export-dropdown button');
    if (exportBtn) exportBtn.style.display = 'none';

})();