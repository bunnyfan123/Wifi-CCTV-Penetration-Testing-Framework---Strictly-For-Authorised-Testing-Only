/**
 * CCTV / IP Camera Scanner Module
 * Handles IP camera discovery, credential testing UI, RTSP enumeration.
 */

const CCTVModule = (() => {
  // ─── State ────────────────────────────────────────────────────────────────
  let scanActive = false;
  let scanId = null;
  let pollInterval = null;
  let cameras = [];

  // ─── Mock Data ────────────────────────────────────────────────────────────
  const MOCK_CAMERAS = [
    {
      ip: '192.168.1.101', port: 80, manufacturer: 'Hikvision', model: 'DS-2CD2T47G2-L',
      firmware: 'V5.7.1', credentials: { found: true, user: 'admin', pass: '12345' },
      rtsp: 'rtsp://192.168.1.101:554/Streaming/Channels/101', auth_required: false,
      cves: ['CVE-2021-36260', 'CVE-2022-28171'], risk: 'critical', open_ports: [80, 443, 554, 8000],
    },
    {
      ip: '192.168.1.102', port: 80, manufacturer: 'Dahua', model: 'IPC-HDW2831T-AS',
      firmware: '2.820.0000000.2.R', credentials: { found: true, user: 'admin', pass: 'admin' },
      rtsp: 'rtsp://192.168.1.102:554/cam/realmonitor?channel=1&subtype=0', auth_required: false,
      cves: ['CVE-2021-33044', 'CVE-2021-33045'], risk: 'critical', open_ports: [80, 554, 37777],
    },
    {
      ip: '192.168.1.105', port: 8080, manufacturer: 'Foscam', model: 'R2M',
      firmware: '2.76.1.6', credentials: { found: true, user: 'admin', pass: '' },
      rtsp: 'rtsp://admin:@192.168.1.105:88/videoMain', auth_required: false,
      cves: ['CVE-2020-9318'], risk: 'high', open_ports: [88, 8080],
    },
    {
      ip: '192.168.1.110', port: 80, manufacturer: 'Axis', model: 'P3245-V',
      firmware: '10.12.187', credentials: { found: false, user: null, pass: null },
      rtsp: 'rtsp://192.168.1.110/axis-media/media.amp', auth_required: true,
      cves: ['CVE-2022-23410'], risk: 'medium', open_ports: [80, 443, 554],
    },
    {
      ip: '192.168.1.120', port: 34567, manufacturer: 'Amcrest', model: 'IP8M-2496EW',
      firmware: 'V4.000.0000', credentials: { found: true, user: 'admin', pass: 'admin' },
      rtsp: 'rtsp://admin:admin@192.168.1.120:554/cam/realmonitor?channel=1', auth_required: false,
      cves: ['CVE-2019-3948'], risk: 'high', open_ports: [80, 554, 34567, 37777],
    },
    {
      ip: '192.168.1.130', port: 80, manufacturer: 'Reolink', model: 'RLC-810A',
      firmware: 'v3.1.0.956', credentials: { found: false, user: null, pass: null },
      rtsp: 'rtsp://admin:@192.168.1.130:554/h264Preview_01_main', auth_required: true,
      cves: [], risk: 'low', open_ports: [80, 554, 9000],
    },
  ];

  const MOCK_LOG_ENTRIES = [
    '[*] Starting CCTV scan on range 192.168.1.0/24...',
    '[*] Scanning for open ports: 80, 443, 554, 8080, 8554, 34567, 37777...',
    '[+] Host up: 192.168.1.101 — ports: 80, 443, 554, 8000',
    '[*] Fingerprinting 192.168.1.101...',
    '[+] Identified: Hikvision DS-2CD2T47G2-L (firmware V5.7.1)',
    '[!] Testing default credentials on Hikvision 192.168.1.101...',
    '[!] CREDENTIALS FOUND: admin:12345 on 192.168.1.101',
    '[!] CVE-2021-36260 APPLIES: Unauthenticated RCE in Hikvision cameras!',
    '[+] Host up: 192.168.1.102 — ports: 80, 554, 37777',
    '[+] Identified: Dahua IPC-HDW2831T-AS (firmware 2.820.0000000.2.R)',
    '[!] CREDENTIALS FOUND: admin:admin on 192.168.1.102',
    '[!] CVE-2021-33044 APPLIES: Auth bypass in Dahua cameras!',
    '[+] Host up: 192.168.1.105 — ports: 88, 8080',
    '[+] Identified: Foscam R2M (firmware 2.76.1.6)',
    '[!] CREDENTIALS FOUND: admin:[empty] on 192.168.1.105',
    '[+] RTSP stream accessible without authentication: rtsp://192.168.1.105:88/videoMain',
    '[+] Host up: 192.168.1.110 — ports: 80, 443, 554',
    '[+] Identified: Axis P3245-V (firmware 10.12.187)',
    '[-] No default credentials found for 192.168.1.110',
    '[+] Host up: 192.168.1.120 — ports: 80, 554, 34567, 37777',
    '[+] Identified: Amcrest IP8M-2496EW (firmware V4.000.0000)',
    '[!] CREDENTIALS FOUND: admin:admin on 192.168.1.120',
    '[+] Host up: 192.168.1.130 — ports: 80, 554, 9000',
    '[+] Identified: Reolink RLC-810A (firmware v3.1.0.956)',
    '[-] No default credentials found for 192.168.1.130',
    '[+] Scan complete. 6 cameras found, 4 with default credentials, 2 with unauthenticated RTSP.',
  ];

  // ─── Init ─────────────────────────────────────────────────────────────────
  function init() {
    const startBtn = document.getElementById('cctv-scan-start');
    const stopBtn = document.getElementById('cctv-scan-stop');
    if (startBtn) startBtn.addEventListener('click', startScan);
    if (stopBtn) stopBtn.addEventListener('click', stopScan);
    renderCameraTable([]);
  }

  // ─── Scan Control ─────────────────────────────────────────────────────────
  async function startScan() {
    if (scanActive) return;

    const target = document.getElementById('cctv-target')?.value || '192.168.1.0/24';
    const modules = Array.from(document.querySelectorAll('.cctv-module-toggle:checked'))
      .map(el => el.dataset.module);

    scanActive = true;
    updateScanUI(true);
    clearLog();
    cameras = [];
    renderCameraTable([]);

    try {
      const resp = await fetch('/api/scan/cctv', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target, modules }),
      });
      if (resp.ok) {
        const data = await resp.json();
        scanId = data.scan_id;
        pollInterval = setInterval(pollScanStatus, 2000);
        return;
      }
    } catch (e) {
      // Demo fallback
    }

    runDemoScan();
  }

  function stopScan() {
    scanActive = false;
    clearInterval(pollInterval);
    updateScanUI(false);
    appendLog('[*] Scan stopped by user.');
  }

  // ─── Demo Mode ────────────────────────────────────────────────────────────
  function runDemoScan() {
    let logIdx = 0;
    let camIdx = 0;
    appendLog('[*] Backend not detected — running in DEMO mode');

    const timer = setInterval(() => {
      if (logIdx < MOCK_LOG_ENTRIES.length && scanActive) {
        const entry = MOCK_LOG_ENTRIES[logIdx++];
        appendLog(entry);

        if (entry.includes('Scan complete') && camIdx < MOCK_CAMERAS.length) {
          cameras = [...MOCK_CAMERAS];
          renderCameraTable(cameras);
          window.PenSec?.updateStats?.('cctv', cameras.length);
          window.PenSec?.addFindings?.(buildFindings(cameras));
        } else if (entry.includes('Identified:') && camIdx < MOCK_CAMERAS.length) {
          cameras.push(MOCK_CAMERAS[camIdx++]);
          renderCameraTable(cameras);
          window.PenSec?.updateStats?.('cctv', cameras.length);
        }
      } else {
        clearInterval(timer);
        if (scanActive) {
          scanActive = false;
          updateScanUI(false);
        }
      }
    }, 700);
  }

  // ─── Backend Polling ──────────────────────────────────────────────────────
  async function pollScanStatus() {
    try {
      const resp = await fetch(`/api/scan/${scanId}/status`);
      const data = await resp.json();
      if (data.logs) data.logs.forEach(appendLog);
      if (data.cameras) { cameras = data.cameras; renderCameraTable(cameras); }
      if (data.status === 'complete') {
        clearInterval(pollInterval);
        scanActive = false;
        updateScanUI(false);
        window.PenSec?.addFindings?.(buildFindings(cameras));
      }
    } catch (e) {
      appendLog('[!] Error polling: ' + e.message);
    }
  }

  // ─── UI Helpers ───────────────────────────────────────────────────────────
  function updateScanUI(active) {
    const startBtn = document.getElementById('cctv-scan-start');
    const stopBtn = document.getElementById('cctv-scan-stop');
    const indicator = document.getElementById('cctv-scan-indicator');
    if (startBtn) { startBtn.disabled = active; startBtn.textContent = active ? 'Scanning...' : 'Start CCTV Scan'; }
    if (stopBtn) { stopBtn.disabled = !active; }
    if (indicator) { indicator.className = active ? 'status-dot active' : 'status-dot'; }
  }

  function appendLog(msg) {
    const terminal = document.getElementById('cctv-log-output');
    if (!terminal) return;
    const line = document.createElement('div');
    line.className = 'log-line';
    if (msg.includes('[!]') || msg.includes('FOUND') || msg.includes('APPLIES')) {
      line.className += ' log-warn';
    } else if (msg.includes('[+]')) {
      line.className += ' log-success';
    } else if (msg.includes('[-]')) {
      line.className += ' log-muted';
    }
    line.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
    terminal.appendChild(line);
    terminal.scrollTop = terminal.scrollHeight;
  }

  function clearLog() {
    const el = document.getElementById('cctv-log-output');
    if (el) el.innerHTML = '';
  }

  // ─── Camera Table ─────────────────────────────────────────────────────────
  function renderCameraTable(cams) {
    const tbody = document.getElementById('cctv-cameras-tbody');
    if (!tbody) return;

    tbody.innerHTML = cams.map(cam => `
      <tr class="table-row ${cam.risk === 'critical' ? 'row-critical' : ''}">
        <td class="td-mono">${cam.ip}</td>
        <td>${cam.port}</td>
        <td>${cam.manufacturer}</td>
        <td>${cam.model || '—'}</td>
        <td class="td-mono">${cam.firmware || '—'}</td>
        <td>${cam.credentials?.found
          ? `<span class="badge badge-critical">✓ ${cam.credentials.user}:${cam.credentials.pass || '[empty]'}</span>`
          : '<span class="badge badge-success">Secured</span>'
        }</td>
        <td>${cam.auth_required === false
          ? '<span class="badge badge-critical">Open</span>'
          : '<span class="badge badge-info">Auth Required</span>'
        }</td>
        <td>${cam.cves?.length > 0
          ? `<span class="badge badge-critical">${cam.cves.length} CVE${cam.cves.length > 1 ? 's' : ''}</span>`
          : '<span class="badge badge-success">None</span>'
        }</td>
        <td>${riskBadge(cam.risk)}</td>
        <td>
          <button class="btn-action" onclick="CCTVModule.showDetails('${cam.ip}')">Details</button>
        </td>
      </tr>
    `).join('');
  }

  function riskBadge(risk) {
    const map = { critical: 'badge-critical', high: 'badge-high', medium: 'badge-warning', low: 'badge-success' };
    return `<span class="badge ${map[risk] || 'badge-info'}">${(risk || 'info').toUpperCase()}</span>`;
  }

  // ─── Findings Builder ─────────────────────────────────────────────────────
  function buildFindings(cams) {
    const findings = [];
    cams.forEach(cam => {
      if (cam.credentials?.found) {
        findings.push({
          id: `cctv-creds-${cam.ip}`,
          title: 'Default Credentials Accepted',
          severity: 'critical',
          category: 'CCTV',
          target: `${cam.manufacturer} ${cam.model} @ ${cam.ip}:${cam.port}`,
          description: `Camera accepts default manufacturer credentials (${cam.credentials.user}:${cam.credentials.pass || '[empty password]'}). This allows full administrative access.`,
          cvss: 9.8,
          remediation: 'Change default credentials immediately. Implement a strong password policy. Consider network segmentation for camera network.',
        });
      }
      if (cam.auth_required === false) {
        findings.push({
          id: `cctv-rtsp-${cam.ip}`,
          title: 'Unauthenticated RTSP Stream',
          severity: 'high',
          category: 'CCTV',
          target: `${cam.manufacturer} ${cam.model} @ ${cam.ip}`,
          description: 'The RTSP video stream is accessible without authentication, exposing live camera footage to anyone on the network.',
          cvss: 7.5,
          remediation: 'Enable RTSP authentication. Restrict camera access to authorized VLANs only.',
        });
      }
      if (cam.cves?.length > 0) {
        cam.cves.forEach(cve => {
          findings.push({
            id: `cctv-cve-${cam.ip}-${cve}`,
            title: `Known Vulnerability: ${cve}`,
            severity: 'critical',
            category: 'CCTV',
            target: `${cam.manufacturer} ${cam.model} @ ${cam.ip} (firmware ${cam.firmware})`,
            description: `Device is running firmware vulnerable to ${cve}. Update firmware immediately.`,
            cvss: 9.8,
            remediation: `Apply the latest firmware update from ${cam.manufacturer}. If no patch is available, isolate device from network.`,
          });
        });
      }
    });
    return findings;
  }

  // ─── Public API ───────────────────────────────────────────────────────────
  function showDetails(ip) {
    const cam = cameras.find(c => c.ip === ip);
    if (!cam) return;
    window.PenSec?.showDetailModal?.('Camera Details', `
      <table class="detail-table">
        <tr><th>IP Address</th><td>${cam.ip}</td></tr>
        <tr><th>Port</th><td>${cam.port}</td></tr>
        <tr><th>Manufacturer</th><td>${cam.manufacturer}</td></tr>
        <tr><th>Model</th><td>${cam.model || 'Unknown'}</td></tr>
        <tr><th>Firmware</th><td>${cam.firmware || 'Unknown'}</td></tr>
        <tr><th>Default Creds</th><td>${cam.credentials?.found ? `${cam.credentials.user}:${cam.credentials.pass || '[empty]'}` : 'Not found'}</td></tr>
        <tr><th>RTSP Stream</th><td class="td-mono">${cam.rtsp || '—'}</td></tr>
        <tr><th>Auth Required</th><td>${cam.auth_required ? 'Yes' : 'NO — OPEN STREAM'}</td></tr>
        <tr><th>Open Ports</th><td>${(cam.open_ports || []).join(', ')}</td></tr>
        <tr><th>CVEs</th><td>${(cam.cves || []).join(', ') || 'None found'}</td></tr>
        <tr><th>Risk Level</th><td>${cam.risk.toUpperCase()}</td></tr>
      </table>
    `);
  }

  function getCameras() { return cameras; }

  return { init, startScan, stopScan, showDetails, getCameras };
})();

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', CCTVModule.init);
} else {
  CCTVModule.init();
}
