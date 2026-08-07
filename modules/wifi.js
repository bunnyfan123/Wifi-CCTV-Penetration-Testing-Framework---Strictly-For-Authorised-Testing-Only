/**
 * WiFi Recon Module
 * Handles all WiFi-related scanning and auditing operations.
 * Communicates with backend /api/scan/wifi endpoint.
 */

const WiFiModule = (() => {
  // ─── State ───────────────────────────────────────────────────────────────
  let scanActive = false;
  let scanId = null;
  let pollInterval = null;
  let networks = [];

  // ─── Mock Data (for offline/demo mode) ────────────────────────────────────
  const MOCK_NETWORKS = [
    { ssid: 'CorporateNet_5G', bssid: 'AA:BB:CC:11:22:33', channel: 36, signal: -42, encryption: 'WPA3', wps: false, clients: 14, vendor: 'Cisco', status: 'secure', risk: 'low' },
    { ssid: 'OfficeWiFi_2.4', bssid: 'DD:EE:FF:44:55:66', channel: 6, signal: -58, encryption: 'WPA2-PSK', wps: true, clients: 7, vendor: 'TP-Link', status: 'vulnerable', risk: 'high' },
    { ssid: 'CCTV_Camera_Net', bssid: '00:11:22:33:44:55', channel: 1, signal: -65, encryption: 'WEP', wps: false, clients: 3, vendor: 'Hikvision', status: 'critical', risk: 'critical' },
    { ssid: 'GuestWiFi', bssid: 'FE:DC:BA:98:76:54', channel: 11, signal: -71, encryption: 'WPA2-PSK', wps: false, clients: 22, vendor: 'Ubiquiti', status: 'secure', risk: 'low' },
    { ssid: 'IoT_Devices', bssid: '12:34:56:78:9A:BC', channel: 6, signal: -55, encryption: 'WPA2-PSK', wps: true, clients: 18, vendor: 'Netgear', status: 'vulnerable', risk: 'medium' },
    { ssid: 'ManagementNet', bssid: 'AB:CD:EF:01:23:45', channel: 149, signal: -49, encryption: 'WPA2-Enterprise', wps: false, clients: 5, vendor: 'Aruba', status: 'secure', risk: 'low' },
    { ssid: 'OfficeWiFi_2.4', bssid: 'DE:AD:BE:EF:CA:FE', channel: 6, signal: -62, encryption: 'WPA2-PSK', wps: true, clients: 0, vendor: 'Unknown', status: 'evil-twin', risk: 'critical' },
  ];

  const MOCK_LOG_ENTRIES = [
    '[*] Initializing wireless interface wlan0...',
    '[*] Setting interface to monitor mode...',
    '[+] Monitor mode enabled on wlan0mon',
    '[*] Starting active AP scan on all channels...',
    '[*] Channel hopping: 1,6,11,36,40,44,149,153...',
    '[+] Discovered AP: OfficeWiFi_2.4 (DD:EE:FF:44:55:66)',
    '[+] Discovered AP: CorporateNet_5G (AA:BB:CC:11:22:33)',
    '[!] WPS enabled detected: OfficeWiFi_2.4 — testing Pixie Dust vulnerability...',
    '[+] Discovered AP: CCTV_Camera_Net (00:11:22:33:44:55)',
    '[!] CRITICAL: WEP encryption detected on CCTV_Camera_Net — easily crackable!',
    '[+] Discovered AP: GuestWiFi (FE:DC:BA:98:76:54)',
    '[+] Discovered AP: IoT_Devices (12:34:56:78:9A:BC)',
    '[!] WPS enabled detected: IoT_Devices — testing Pixie Dust vulnerability...',
    '[!] EVIL TWIN DETECTED: Duplicate SSID "OfficeWiFi_2.4" with different BSSID DE:AD:BE:EF:CA:FE',
    '[+] Discovered AP: ManagementNet (AB:CD:EF:01:23:45)',
    '[*] WPS audit complete: 2 vulnerable networks found',
    '[*] Evil Twin scan complete: 1 rogue AP detected',
    '[+] Scan complete. 7 networks discovered, 3 vulnerabilities found.',
  ];

  // ─── DOM References ───────────────────────────────────────────────────────
  const getEl = (id) => document.getElementById(id);

  // ─── Initialization ───────────────────────────────────────────────────────
  function init() {
    // Bind start/stop buttons
    const startBtn = getEl('wifi-scan-start');
    const stopBtn = getEl('wifi-scan-stop');
    if (startBtn) startBtn.addEventListener('click', startScan);
    if (stopBtn) stopBtn.addEventListener('click', stopScan);

    // Module toggles
    document.querySelectorAll('.wifi-module-toggle').forEach(toggle => {
      toggle.addEventListener('change', onModuleToggle);
    });

    // Render empty table
    renderNetworksTable([]);
  }

  // ─── Scan Control ─────────────────────────────────────────────────────────
  async function startScan() {
    if (scanActive) return;

    const iface = getEl('wifi-interface')?.value || 'wlan0';
    const modules = getActiveModules();

    scanActive = true;
    updateScanUI(true);
    clearLog();
    networks = [];
    renderNetworksTable([]);

    // Try real backend first
    try {
      const resp = await fetch('/api/scan/wifi', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interface: iface, modules }),
      });
      if (resp.ok) {
        const data = await resp.json();
        scanId = data.scan_id;
        pollInterval = setInterval(pollScanStatus, 2000);
        return;
      }
    } catch (e) {
      // Backend not available — run demo mode
    }

    // Demo mode: simulate scan
    runDemoScan();
  }

  function stopScan() {
    scanActive = false;
    clearInterval(pollInterval);
    updateScanUI(false);
    appendLog('[*] Scan stopped by user.');
    if (scanId) {
      fetch(`/api/scan/${scanId}/stop`, { method: 'POST' }).catch(() => {});
      scanId = null;
    }
  }

  // ─── Demo Mode ────────────────────────────────────────────────────────────
  function runDemoScan() {
    let logIdx = 0;
    let netIdx = 0;
    appendLog('[*] Backend not detected — running in DEMO mode');

    const logTimer = setInterval(() => {
      if (logIdx < MOCK_LOG_ENTRIES.length && scanActive) {
        appendLog(MOCK_LOG_ENTRIES[logIdx++]);

        // Add network when discovered
        if (MOCK_LOG_ENTRIES[logIdx - 1].includes('Discovered AP') && netIdx < MOCK_NETWORKS.length) {
          networks.push(MOCK_NETWORKS[netIdx++]);
          renderNetworksTable(networks);
          window.PenSec?.updateStats?.('wifi', networks.length);
        }
      } else {
        clearInterval(logTimer);
        if (scanActive) {
          scanActive = false;
          updateScanUI(false);
          // Push remaining networks
          while (netIdx < MOCK_NETWORKS.length) {
            networks.push(MOCK_NETWORKS[netIdx++]);
          }
          renderNetworksTable(networks);
          window.PenSec?.updateStats?.('wifi', networks.length);
          window.PenSec?.addFindings?.(buildFindings(networks));
        }
      }
    }, 600);
  }

  // ─── Backend Polling ──────────────────────────────────────────────────────
  async function pollScanStatus() {
    try {
      const resp = await fetch(`/api/scan/${scanId}/status`);
      const data = await resp.json();

      if (data.logs) data.logs.forEach(appendLog);
      if (data.networks) {
        networks = data.networks;
        renderNetworksTable(networks);
      }

      if (data.status === 'complete') {
        clearInterval(pollInterval);
        scanActive = false;
        updateScanUI(false);
        window.PenSec?.addFindings?.(buildFindings(networks));
      }
    } catch (e) {
      appendLog('[!] Error polling scan status: ' + e.message);
    }
  }

  // ─── UI Helpers ───────────────────────────────────────────────────────────
  function updateScanUI(active) {
    const startBtn = getEl('wifi-scan-start');
    const stopBtn = getEl('wifi-scan-stop');
    const indicator = getEl('wifi-scan-indicator');
    const scannerAnim = getEl('wifi-scanner-anim');

    if (startBtn) { startBtn.disabled = active; startBtn.textContent = active ? 'Scanning...' : 'Start Scan'; }
    if (stopBtn) { stopBtn.disabled = !active; }
    if (indicator) { indicator.className = active ? 'status-dot active' : 'status-dot'; }
    if (scannerAnim) { scannerAnim.className = active ? 'scanner-animation active' : 'scanner-animation'; }
  }

  function appendLog(msg) {
    const terminal = getEl('wifi-log-output');
    if (!terminal) return;
    const line = document.createElement('div');
    line.className = 'log-line';
    if (msg.includes('[!]') || msg.includes('CRITICAL') || msg.includes('EVIL TWIN')) {
      line.className += ' log-warn';
    } else if (msg.includes('[+]')) {
      line.className += ' log-success';
    }
    line.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
    terminal.appendChild(line);
    terminal.scrollTop = terminal.scrollHeight;
  }

  function clearLog() {
    const terminal = getEl('wifi-log-output');
    if (terminal) terminal.innerHTML = '';
  }

  function getActiveModules() {
    return Array.from(document.querySelectorAll('.wifi-module-toggle:checked'))
      .map(el => el.dataset.module);
  }

  function onModuleToggle(e) {
    const module = e.target.dataset.module;
    const enabled = e.target.checked;
    appendLog(`[*] Module "${module}" ${enabled ? 'enabled' : 'disabled'}`);
  }

  // ─── Network Table ────────────────────────────────────────────────────────
  function renderNetworksTable(nets) {
    const tbody = getEl('wifi-networks-tbody');
    if (!tbody) return;

    tbody.innerHTML = nets.map(net => `
      <tr class="table-row ${net.risk === 'critical' ? 'row-critical' : ''}">
        <td class="td-ssid">
          ${net.ssid}
          ${net.status === 'evil-twin' ? '<span class="badge badge-critical">EVIL TWIN</span>' : ''}
        </td>
        <td class="td-mono">${net.bssid}</td>
        <td>${net.channel}</td>
        <td class="td-signal">
          <span class="signal-bar" data-strength="${signalStrength(net.signal)}">
            ${signalBars(net.signal)}
          </span>
          ${net.signal} dBm
        </td>
        <td>${encBadge(net.encryption)}</td>
        <td>${net.wps ? '<span class="badge badge-warning">WPS</span>' : '<span class="badge badge-success">Off</span>'}</td>
        <td>${net.vendor || '—'}</td>
        <td>${riskBadge(net.risk)}</td>
        <td>
          <button class="btn-action" onclick="WiFiModule.showDetails('${net.bssid}')">Details</button>
        </td>
      </tr>
    `).join('');
  }

  function signalStrength(dbm) {
    if (dbm > -50) return 'excellent';
    if (dbm > -65) return 'good';
    if (dbm > -75) return 'fair';
    return 'poor';
  }

  function signalBars(dbm) {
    const strength = signalStrength(dbm);
    const bars = { excellent: 4, good: 3, fair: 2, poor: 1 };
    const count = bars[strength];
    return Array.from({ length: 4 }, (_, i) =>
      `<span class="bar ${i < count ? 'bar-filled' : ''}"></span>`
    ).join('');
  }

  function encBadge(enc) {
    const map = {
      'WEP': 'badge-critical',
      'WPA': 'badge-warning',
      'WPA2-PSK': 'badge-warning',
      'WPA2-Enterprise': 'badge-success',
      'WPA3': 'badge-success',
    };
    const cls = map[enc] || 'badge-info';
    return `<span class="badge ${cls}">${enc}</span>`;
  }

  function riskBadge(risk) {
    const map = {
      critical: 'badge-critical',
      high: 'badge-high',
      medium: 'badge-warning',
      low: 'badge-success',
      info: 'badge-info',
    };
    return `<span class="badge ${map[risk] || 'badge-info'}">${risk.toUpperCase()}</span>`;
  }

  // ─── Findings Builder ─────────────────────────────────────────────────────
  function buildFindings(nets) {
    const findings = [];

    nets.forEach(net => {
      if (net.encryption === 'WEP') {
        findings.push({
          id: `wifi-wep-${net.bssid}`,
          title: 'WEP Encryption in Use',
          severity: 'critical',
          category: 'WiFi',
          target: `${net.ssid} (${net.bssid})`,
          description: 'WEP (Wired Equivalent Privacy) is cryptographically broken and can be cracked in minutes using freely available tools.',
          cvss: 9.8,
          remediation: 'Upgrade to WPA3 immediately. WEP provides no meaningful security.',
        });
      }
      if (net.wps) {
        findings.push({
          id: `wifi-wps-${net.bssid}`,
          title: 'WPS Enabled — Pixie Dust Vulnerability',
          severity: 'high',
          category: 'WiFi',
          target: `${net.ssid} (${net.bssid})`,
          description: 'Wi-Fi Protected Setup (WPS) has known vulnerabilities including Pixie Dust and brute-force PIN attacks.',
          cvss: 7.5,
          remediation: 'Disable WPS on all access points. It provides a weaker attack surface than WPA2/WPA3.',
        });
      }
      if (net.status === 'evil-twin') {
        findings.push({
          id: `wifi-eviltwin-${net.bssid}`,
          title: 'Evil Twin / Rogue AP Detected',
          severity: 'critical',
          category: 'WiFi',
          target: `${net.ssid} (${net.bssid})`,
          description: 'A rogue access point is broadcasting the same SSID as a legitimate network. This enables man-in-the-middle attacks.',
          cvss: 9.1,
          remediation: 'Investigate and locate the rogue AP immediately. Deploy WIDS (Wireless Intrusion Detection System).',
        });
      }
    });

    return findings;
  }

  // ─── Public API ───────────────────────────────────────────────────────────
  function showDetails(bssid) {
    const net = networks.find(n => n.bssid === bssid);
    if (!net) return;
    window.PenSec?.showDetailModal?.('WiFi Network Details', `
      <table class="detail-table">
        <tr><th>SSID</th><td>${net.ssid}</td></tr>
        <tr><th>BSSID</th><td>${net.bssid}</td></tr>
        <tr><th>Channel</th><td>${net.channel}</td></tr>
        <tr><th>Signal</th><td>${net.signal} dBm</td></tr>
        <tr><th>Encryption</th><td>${net.encryption}</td></tr>
        <tr><th>WPS</th><td>${net.wps ? 'Enabled (VULNERABLE)' : 'Disabled'}</td></tr>
        <tr><th>Vendor</th><td>${net.vendor || 'Unknown'}</td></tr>
        <tr><th>Active Clients</th><td>${net.clients}</td></tr>
        <tr><th>Risk Level</th><td>${net.risk.toUpperCase()}</td></tr>
        <tr><th>Status</th><td>${net.status}</td></tr>
      </table>
    `);
  }

  function getNetworks() { return networks; }
  function isActive() { return scanActive; }

  return { init, startScan, stopScan, showDetails, getNetworks, isActive };
})();

// Auto-initialize when DOM is ready
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', WiFiModule.init);
} else {
  WiFiModule.init();
}
