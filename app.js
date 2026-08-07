/**
 * PenSec Framework — Core Application Controller (app.js)
 * Manages navigation, global state, findings aggregation,
 * risk scoring, reporting, and UI coordination.
 */

const PenSec = (() => {
  // ─── Global State ─────────────────────────────────────────────────────────
  const state = {
    currentPanel: 'overview',
    findings: [],
    wifiNetworks: 0,
    cctvCameras: 0,
    reportHtml: null,
    sidebarOpen: true,
    settings: JSON.parse(localStorage.getItem('pensec_settings') || '{}'),
  };

  // ─── Init ─────────────────────────────────────────────────────────────────
  function init() {
    // Show disclaimer
    document.getElementById('disclaimer-overlay').classList.remove('hidden');

    // Set today's date in report form
    const dateEl = document.getElementById('report-date');
    if (dateEl) dateEl.value = new Date().toISOString().split('T')[0];

    // Start header clock
    updateClock();
    setInterval(updateClock, 1000);

    // Try backend connection
    testBackendConnection(true);

    // Load saved settings
    loadSettings();
  }

  function acceptDisclaimer() {
    document.getElementById('disclaimer-overlay').classList.add('hidden');
    document.getElementById('app').classList.remove('hidden');
    showToast('Welcome to PenSec Framework. Remember: only test systems you are authorized to test.', 'info', 6000);
  }

  // ─── Navigation ───────────────────────────────────────────────────────────
  function navigate(panel) {
    // Update panel visibility
    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    const target = document.getElementById(`panel-${panel}`);
    if (target) target.classList.add('active');

    // Update nav items
    document.querySelectorAll('.nav-item').forEach(item => item.classList.remove('active'));
    const navBtn = document.getElementById(`nav-${panel}`);
    if (navBtn) { navBtn.classList.add('active'); navBtn.setAttribute('aria-selected', 'true'); }

    // Reset others
    document.querySelectorAll('.nav-item:not(#nav-' + panel + ')').forEach(b => b.setAttribute('aria-selected', 'false'));

    // Update breadcrumb
    const labels = {
      overview: 'Overview', wifi: 'WiFi Recon', cctv: 'CCTV Scanner',
      vulns: 'Vulnerabilities', reports: 'Reports', settings: 'Settings',
    };
    const bc = document.getElementById('breadcrumb-text');
    if (bc) bc.textContent = labels[panel] || panel;

    state.currentPanel = panel;

    // Update vulns panel if navigating there
    if (panel === 'vulns') renderVulnsPanel();
  }

  function toggleSidebar() {
    state.sidebarOpen = !state.sidebarOpen;
    const sidebar = document.getElementById('sidebar');
    const app = document.getElementById('app');
    if (state.sidebarOpen) {
      sidebar?.classList.remove('sidebar--collapsed');
      app?.classList.remove('app--sidebar-collapsed');
    } else {
      sidebar?.classList.add('sidebar--collapsed');
      app?.classList.add('app--sidebar-collapsed');
    }
  }

  // ─── Quick Scan ───────────────────────────────────────────────────────────
  function quickScan(type) {
    navigate(type);
    setTimeout(() => {
      if (type === 'wifi') WiFiModule.startScan();
      if (type === 'cctv') CCTVModule.startScan();
    }, 300);
  }

  function emergencyStop() {
    WiFiModule.stopScan();
    CCTVModule.stopScan();
    showToast('All scans stopped.', 'warning');
  }

  // ─── Stats Management ─────────────────────────────────────────────────────
  function updateStats(type, count) {
    if (type === 'wifi') {
      state.wifiNetworks = count;
      setEl('stat-networks', count);
      setEl('header-networks', count);
      const badge = document.getElementById('nav-wifi-badge');
      if (badge) { badge.textContent = count; badge.classList.toggle('hidden', count === 0); }
    }
    if (type === 'cctv') {
      state.cctvCameras = count;
      setEl('stat-cameras', count);
      setEl('header-cameras', count);
      const badge = document.getElementById('nav-cctv-badge');
      if (badge) { badge.textContent = count; badge.classList.toggle('hidden', count === 0); }
    }
  }

  // ─── Findings Management ──────────────────────────────────────────────────
  function addFindings(newFindings) {
    newFindings.forEach(f => {
      if (!state.findings.find(ex => ex.id === f.id)) {
        state.findings.push(f);
      }
    });

    const total = state.findings.length;
    const criticalCount = state.findings.filter(f => f.severity === 'critical').length;

    setEl('stat-vulns', total);
    setEl('stat-vulns-critical', `${criticalCount} critical`);
    setEl('header-findings', total);

    const badge = document.getElementById('nav-vulns-badge');
    if (badge) { badge.textContent = total; badge.classList.toggle('hidden', total === 0); }

    // Update risk score
    updateRiskScore();

    // Update timeline
    updateTimeline();

    // If already on vulns panel, refresh
    if (state.currentPanel === 'vulns') renderVulnsPanel();

    showToast(`${newFindings.length} new finding(s) added.`, 'warning');
  }

  function updateRiskScore() {
    const score = calculateRiskScore(state.findings);
    const label = score >= 90 ? 'CRITICAL' : score >= 70 ? 'HIGH' : score >= 40 ? 'MEDIUM' : score > 0 ? 'LOW' : 'No Data';
    const color = score >= 90 ? '#ff4d6d' : score >= 70 ? '#ff8c00' : score >= 40 ? '#ffd166' : '#06d6a0';

    setEl('stat-risk-score', score > 0 ? score : '—');
    setEl('stat-risk-label', label);

    // Animate gauge
    const fill = document.getElementById('gauge-fill');
    const scoreText = document.getElementById('gauge-score-text');
    const labelText = document.getElementById('gauge-label-text');

    if (fill && score > 0) {
      const totalLength = 251.2;
      const offset = totalLength - (score / 100) * totalLength;
      fill.style.strokeDashoffset = offset;
      fill.style.stroke = color;
    }
    if (scoreText) scoreText.textContent = score > 0 ? score : '—';
    if (labelText) { labelText.textContent = label; labelText.style.fill = color; }
  }

  function calculateRiskScore(findings) {
    if (!findings.length) return 0;
    const weights = { critical: 10, high: 7, medium: 4, low: 1 };
    const total = findings.reduce((sum, f) => sum + (weights[f.severity] || 1), 0);
    const max = findings.length * 10;
    return Math.min(100, Math.round((total / max) * 100));
  }

  function updateTimeline() {
    const container = document.getElementById('findings-timeline');
    if (!container) return;

    const recent = [...state.findings].slice(-8).reverse();
    if (!recent.length) {
      container.innerHTML = '<div class="timeline-empty">No findings yet. Run a scan to discover vulnerabilities.</div>';
      return;
    }

    container.innerHTML = recent.map(f => `
      <div class="timeline-item">
        <div class="timeline-dot timeline-dot--${f.severity}"></div>
        <div class="timeline-content">
          <div class="timeline-title">${f.title}</div>
          <div class="timeline-meta">
            <span class="badge badge-${f.severity === 'critical' ? 'critical' : f.severity === 'high' ? 'high' : f.severity === 'medium' ? 'warning' : 'success'}">${f.severity.toUpperCase()}</span>
            <span class="timeline-target">${f.target}</span>
          </div>
        </div>
      </div>
    `).join('');
  }

  // ─── Vulnerabilities Panel ────────────────────────────────────────────────
  function renderVulnsPanel() {
    const container = document.getElementById('vulns-container');
    if (!container) return;

    const severityFilter = document.getElementById('vuln-filter-severity')?.value || 'all';
    const categoryFilter = document.getElementById('vuln-filter-category')?.value || 'all';

    let filtered = state.findings;
    if (severityFilter !== 'all') filtered = filtered.filter(f => f.severity === severityFilter);
    if (categoryFilter !== 'all') filtered = filtered.filter(f => f.category === categoryFilter);

    if (!filtered.length) {
      container.innerHTML = `
        <div class="vuln-empty-state">
          <div class="empty-icon">🔍</div>
          <p>No vulnerabilities match the current filter.</p>
        </div>`;
      return;
    }

    const groups = { critical: [], high: [], medium: [], low: [] };
    filtered.forEach(f => { if (groups[f.severity]) groups[f.severity].push(f); });

    const severityOrder = ['critical', 'high', 'medium', 'low'];
    const severityLabels = { critical: '🔴 Critical', high: '🟠 High', medium: '🟡 Medium', low: '🟢 Low' };

    container.innerHTML = severityOrder
      .filter(sev => groups[sev].length > 0)
      .map(sev => `
        <div class="vuln-group">
          <div class="vuln-group-header">
            <h2 class="vuln-group-title">${severityLabels[sev]}</h2>
            <span class="vuln-group-count">${groups[sev].length}</span>
          </div>
          <div class="vuln-cards">
            ${groups[sev].map(f => `
              <div class="vuln-card vuln-card--${f.severity}">
                <div class="vuln-card-header">
                  <div class="vuln-card-title">${f.title}</div>
                  <div class="vuln-card-meta">
                    <span class="badge badge-info">${f.category}</span>
                    <span class="badge badge-${f.severity === 'critical' ? 'critical' : f.severity === 'high' ? 'high' : f.severity === 'medium' ? 'warning' : 'success'}">CVSS ${f.cvss?.toFixed(1) || 'N/A'}</span>
                  </div>
                </div>
                <div class="vuln-target">Target: <code>${f.target}</code></div>
                <div class="vuln-desc">${f.description}</div>
                <div class="vuln-remediation">
                  <strong>Remediation:</strong> ${f.remediation}
                </div>
              </div>
            `).join('')}
          </div>
        </div>
      `).join('');
  }

  function filterVulns() {
    renderVulnsPanel();
  }

  // ─── Detail Modal ─────────────────────────────────────────────────────────
  function showDetailModal(title, bodyHtml) {
    const overlay = document.getElementById('detail-modal-overlay');
    const titleEl = document.getElementById('detail-modal-title');
    const bodyEl = document.getElementById('detail-modal-body');
    if (!overlay) return;
    titleEl.textContent = title;
    bodyEl.innerHTML = bodyHtml;
    overlay.classList.remove('hidden');
  }

  function closeDetailModal() {
    document.getElementById('detail-modal-overlay')?.classList.add('hidden');
  }

  // ─── Report Generation ────────────────────────────────────────────────────
  function generateReport() {
    const client = document.getElementById('report-client')?.value || 'Client';
    const tester = document.getElementById('report-tester')?.value || 'Security Team';
    const scope = document.getElementById('report-scope')?.value || 'Not specified';
    const date = document.getElementById('report-date')?.value || new Date().toISOString().split('T')[0];
    const reportType = document.querySelector('input[name="report-type"]:checked')?.value || 'technical';

    if (!state.findings.length) {
      showToast('No findings to report. Run scans first.', 'warning');
      return;
    }

    const html = buildReportHtml({ client, tester, scope, date, reportType }, state.findings);
    state.reportHtml = html;

    const previewCard = document.getElementById('report-preview-card');
    const iframe = document.getElementById('report-preview-iframe');
    if (previewCard && iframe) {
      previewCard.style.display = '';
      iframe.srcdoc = html;
    }

    showToast('Report generated successfully!', 'success');
  }

  function downloadReport() {
    if (!state.reportHtml) { showToast('Generate a report first.', 'warning'); return; }
    const blob = new Blob([state.reportHtml], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `pensec_report_${new Date().toISOString().split('T')[0]}.html`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function exportJSON() {
    const data = {
      generated: new Date().toISOString(),
      wifiNetworks: WiFiModule.getNetworks(),
      cctvCameras: CCTVModule.getCameras(),
      findings: state.findings,
      riskScore: calculateRiskScore(state.findings),
    };
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `pensec_findings_${new Date().toISOString().split('T')[0]}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('JSON exported.', 'success');
  }

  function buildReportHtml(meta, findings) {
    const riskScore = calculateRiskScore(findings);
    const critical = findings.filter(f => f.severity === 'critical').length;
    const high = findings.filter(f => f.severity === 'high').length;
    const medium = findings.filter(f => f.severity === 'medium').length;
    const low = findings.filter(f => f.severity === 'low').length;

    const severityColor = { critical: '#ff4d6d', high: '#ff8c00', medium: '#ffd166', low: '#06d6a0' };

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>PenSec Framework — Security Assessment Report</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', Arial, sans-serif; background: #fff; color: #1a1a2e; line-height: 1.6; }
  .cover { background: linear-gradient(135deg, #0a0d14 0%, #0f1c3a 100%); color: #e8eaf2; padding: 80px 60px; min-height: 300px; }
  .cover h1 { font-size: 2.5rem; color: #00d4ff; margin-bottom: 0.5rem; }
  .cover h2 { font-size: 1.2rem; font-weight: 400; opacity: 0.7; margin-bottom: 2rem; }
  .cover-meta { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; font-size: 0.9rem; }
  .cover-meta-item { border-left: 3px solid #00d4ff; padding-left: 1rem; }
  .cover-meta-label { opacity: 0.6; font-size: 0.75rem; text-transform: uppercase; }
  .cover-meta-value { font-size: 1rem; font-weight: 600; }
  .section { padding: 40px 60px; border-bottom: 1px solid #e5e7eb; }
  h2.section-title { font-size: 1.5rem; color: #0f1c3a; margin-bottom: 1rem; border-bottom: 2px solid #00d4ff; padding-bottom: 0.5rem; }
  .risk-matrix { display: flex; gap: 1rem; margin: 1.5rem 0; flex-wrap: wrap; }
  .risk-box { flex: 1; min-width: 100px; padding: 1.5rem 1rem; border-radius: 8px; text-align: center; color: white; }
  .risk-box-count { font-size: 2.5rem; font-weight: 700; }
  .risk-box-label { font-size: 0.8rem; opacity: 0.9; text-transform: uppercase; }
  .finding-card { border: 1px solid #e5e7eb; border-radius: 8px; margin: 1rem 0; overflow: hidden; }
  .finding-header { display: flex; justify-content: space-between; align-items: center; padding: 1rem 1.5rem; background: #f9fafb; }
  .finding-title { font-size: 1rem; font-weight: 600; }
  .badge { display: inline-block; padding: 3px 10px; border-radius: 20px; font-size: 0.75rem; font-weight: 600; color: white; }
  .badge-critical { background: #ff4d6d; }
  .badge-high { background: #ff8c00; }
  .badge-medium { background: #ffd166; color: #333; }
  .badge-low { background: #06d6a0; }
  .finding-body { padding: 1.5rem; }
  .finding-body p { margin: 0.5rem 0; }
  .finding-target { font-family: monospace; background: #f3f4f6; padding: 2px 8px; border-radius: 4px; font-size: 0.85rem; }
  .remediation { background: #f0fdf4; border-left: 4px solid #06d6a0; padding: 1rem 1.5rem; margin-top: 1rem; border-radius: 0 8px 8px 0; }
  .footer { background: #0a0d14; color: #8892a4; text-align: center; padding: 2rem; font-size: 0.8rem; }
  .disclaimer { background: #fff3cd; border: 1px solid #ffc107; border-radius: 8px; padding: 1rem 1.5rem; margin: 1rem 0; font-size: 0.9rem; }
</style>
</head>
<body>
<div class="cover">
  <h1>Security Assessment Report</h1>
  <h2>WiFi + CCTV Infrastructure Penetration Test</h2>
  <div class="cover-meta">
    <div class="cover-meta-item"><div class="cover-meta-label">Client</div><div class="cover-meta-value">${meta.client}</div></div>
    <div class="cover-meta-item"><div class="cover-meta-label">Assessor</div><div class="cover-meta-value">${meta.tester}</div></div>
    <div class="cover-meta-item"><div class="cover-meta-label">Scope</div><div class="cover-meta-value">${meta.scope}</div></div>
    <div class="cover-meta-item"><div class="cover-meta-label">Date</div><div class="cover-meta-value">${meta.date}</div></div>
    <div class="cover-meta-item"><div class="cover-meta-label">Overall Risk Score</div><div class="cover-meta-value" style="color:#00d4ff;font-size:1.5rem;">${riskScore}/100</div></div>
    <div class="cover-meta-item"><div class="cover-meta-label">Total Findings</div><div class="cover-meta-value">${findings.length}</div></div>
  </div>
</div>

<div class="section">
  <h2 class="section-title">Risk Summary</h2>
  <div class="risk-matrix">
    <div class="risk-box" style="background:${severityColor.critical}"><div class="risk-box-count">${critical}</div><div class="risk-box-label">Critical</div></div>
    <div class="risk-box" style="background:${severityColor.high}"><div class="risk-box-count">${high}</div><div class="risk-box-label">High</div></div>
    <div class="risk-box" style="background:${severityColor.medium};color:#333"><div class="risk-box-count">${medium}</div><div class="risk-box-label">Medium</div></div>
    <div class="risk-box" style="background:${severityColor.low}"><div class="risk-box-count">${low}</div><div class="risk-box-label">Low</div></div>
  </div>
  <p>The assessment identified <strong>${findings.length}</strong> security issues across WiFi networks and CCTV/IP camera infrastructure. The overall risk score of <strong>${riskScore}/100</strong> indicates ${riskScore >= 90 ? 'CRITICAL — immediate remediation required' : riskScore >= 70 ? 'HIGH — urgent action needed' : riskScore >= 40 ? 'MEDIUM — remediation recommended' : 'LOW — minor improvements suggested'}.</p>
</div>

<div class="section">
  <h2 class="section-title">Detailed Findings</h2>
  <div class="disclaimer">⚠ This report was generated from an authorized security assessment. All findings should be treated as confidential and used only for remediation purposes.</div>
  ${findings.map((f, i) => `
    <div class="finding-card">
      <div class="finding-header">
        <div class="finding-title">${i + 1}. ${f.title}</div>
        <div>
          <span class="badge badge-${f.severity === 'critical' ? 'critical' : f.severity === 'high' ? 'high' : f.severity === 'medium' ? 'medium' : 'low'}">${f.severity.toUpperCase()}</span>
          <span class="badge" style="background:#4a5568;margin-left:4px;">CVSS ${f.cvss?.toFixed(1) || 'N/A'}</span>
          <span class="badge" style="background:#1e3a5f;margin-left:4px;">${f.category}</span>
        </div>
      </div>
      <div class="finding-body">
        <p><strong>Affected Target:</strong> <span class="finding-target">${f.target}</span></p>
        <p><strong>Description:</strong> ${f.description}</p>
        <div class="remediation"><strong>Remediation:</strong> ${f.remediation}</div>
      </div>
    </div>
  `).join('')}
</div>

<div class="footer">
  <p>Generated by PenSec Framework v2.0 | ${new Date().toLocaleString()} | For authorized use only</p>
</div>
</body>
</html>`;
  }

  // ─── Backend Connection ───────────────────────────────────────────────────
  async function testBackendConnection(silent = false) {
    const url = document.getElementById('backend-url')?.value || 'http://localhost:5000';
    try {
      const resp = await fetch(`${url}/api/status`, { signal: AbortSignal.timeout(3000) });
      if (resp.ok) {
        const dot = document.getElementById('backend-status-dot');
        const label = document.getElementById('backend-status-label');
        if (dot) dot.className = 'status-dot active';
        if (label) label.textContent = 'Backend Connected';
        if (!silent) showToast('Backend connected successfully!', 'success');
        return true;
      }
    } catch (e) {
      // Not available
    }
    if (!silent) showToast('Backend not reachable. Running in demo mode.', 'warning');
    return false;
  }

  // ─── Settings ─────────────────────────────────────────────────────────────
  function saveSettings() {
    const settings = {
      shodanKey: document.getElementById('shodan-api-key')?.value,
      nvdKey: document.getElementById('nvd-api-key')?.value,
      backendUrl: document.getElementById('backend-url')?.value,
      wordlistPath: document.getElementById('wordlist-path')?.value,
      outputDir: document.getElementById('output-dir')?.value,
    };
    localStorage.setItem('pensec_settings', JSON.stringify(settings));
    state.settings = settings;
    showToast('Settings saved.', 'success');
  }

  function loadSettings() {
    const s = state.settings;
    if (s.shodanKey) { const el = document.getElementById('shodan-api-key'); if (el) el.value = s.shodanKey; }
    if (s.nvdKey) { const el = document.getElementById('nvd-api-key'); if (el) el.value = s.nvdKey; }
    if (s.backendUrl) { const el = document.getElementById('backend-url'); if (el) el.value = s.backendUrl; }
    if (s.wordlistPath) { const el = document.getElementById('wordlist-path'); if (el) el.value = s.wordlistPath; }
    if (s.outputDir) { const el = document.getElementById('output-dir'); if (el) el.value = s.outputDir; }
  }

  // ─── Toast Notifications ──────────────────────────────────────────────────
  function showToast(message, type = 'info', duration = 4000) {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = `toast toast--${type}`;
    const icons = { success: '✓', warning: '⚠', error: '✕', info: 'ℹ' };
    toast.innerHTML = `<span class="toast-icon">${icons[type] || 'ℹ'}</span><span class="toast-message">${message}</span>`;
    container.appendChild(toast);

    // Animate in
    requestAnimationFrame(() => toast.classList.add('toast--visible'));

    // Remove after duration
    setTimeout(() => {
      toast.classList.remove('toast--visible');
      setTimeout(() => toast.remove(), 400);
    }, duration);
  }

  // ─── Utilities ────────────────────────────────────────────────────────────
  function setEl(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
  }

  function updateClock() {
    const el = document.getElementById('header-time');
    if (el) el.textContent = new Date().toLocaleTimeString();
  }

  // ─── Auto-init ────────────────────────────────────────────────────────────
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  return {
    acceptDisclaimer, navigate, toggleSidebar, quickScan, emergencyStop,
    updateStats, addFindings, filterVulns,
    showDetailModal, closeDetailModal,
    generateReport, downloadReport, exportJSON,
    testBackendConnection, saveSettings,
    showToast,
  };
})();
