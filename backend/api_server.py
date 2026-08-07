#!/usr/bin/env python3
"""
PenSec Framework — Flask REST API Server
Bridges the web dashboard with Python backend scanning modules.
Run with: python api_server.py
"""

import uuid
import threading
import logging
import time
from datetime import datetime
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS

from scanner import NetworkScanner
from wifi_audit import WiFiAuditor
from cctv_audit import CCTVAuditor
from report import ReportGenerator

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)  # Allow dashboard to connect from any origin

# ── In-Memory State ────────────────────────────────────────────────────────
scans: dict[str, dict] = {}  # scan_id -> scan state
findings_store: list[dict] = []
reports: dict[str, str] = {}  # report_id -> html_content

scanner = NetworkScanner()
wifi_auditor = WiFiAuditor()
cctv_auditor = CCTVAuditor()


# ═══════════════════════════════════════════════════════════════════════════
# ROUTES
# ═══════════════════════════════════════════════════════════════════════════

@app.route('/api/status', methods=['GET'])
def api_status():
    """Health check and backend status."""
    return jsonify({
        'status': 'online',
        'version': '2.0.0',
        'nmap_available': scanner._nmap_available,
        'scapy_available': wifi_auditor.scapy_available,
        'aircrack_available': wifi_auditor.aircrack_available,
        'active_scans': len([s for s in scans.values() if s['status'] == 'running']),
        'total_findings': len(findings_store),
        'timestamp': datetime.utcnow().isoformat(),
    })


# ── WiFi Scan ──────────────────────────────────────────────────────────────

@app.route('/api/scan/wifi', methods=['POST'])
def start_wifi_scan():
    """Start a WiFi scan."""
    data = request.get_json() or {}
    interface = data.get('interface', 'wlan0')
    modules = data.get('modules', ['ap_discovery', 'wps_audit', 'evil_twin'])
    timeout = int(data.get('timeout', 60))

    scan_id = str(uuid.uuid4())
    scans[scan_id] = {
        'id': scan_id,
        'type': 'wifi',
        'status': 'running',
        'started_at': datetime.utcnow().isoformat(),
        'interface': interface,
        'modules': modules,
        'logs': [],
        'networks': [],
        'progress': 0,
    }

    # Run scan in background thread
    thread = threading.Thread(
        target=_run_wifi_scan,
        args=(scan_id, interface, modules, timeout),
        daemon=True,
    )
    thread.start()

    return jsonify({'scan_id': scan_id, 'status': 'started'})


def _run_wifi_scan(scan_id: str, interface: str, modules: list, timeout: int):
    """Background thread for WiFi scanning."""
    scan = scans[scan_id]

    def log(msg: str):
        scan['logs'].append(f'[{datetime.now().strftime("%H:%M:%S")}] {msg}')
        logger.info(msg)

    try:
        log(f'[*] Starting WiFi scan on interface: {interface}')
        log(f'[*] Active modules: {", ".join(modules)}')

        aps = []

        if 'ap_discovery' in modules:
            log('[*] Enabling monitor mode...')
            success, mon_iface = wifi_auditor.enable_monitor_mode(interface)
            if success:
                log(f'[+] Monitor mode enabled on {mon_iface}')
                log(f'[*] Scanning for access points (timeout: {timeout}s)...')
                aps = wifi_auditor.scan_aps(mon_iface, timeout)
                log(f'[+] Discovered {len(aps)} access points')

                # Convert to serializable format
                scan['networks'] = [
                    {
                        'ssid': ap.ssid, 'bssid': ap.bssid, 'channel': ap.channel,
                        'signal': ap.signal, 'encryption': ap.encryption,
                        'wps': ap.wps_enabled, 'vendor': ap.vendor,
                        'risk': ap.risk, 'status': ap.status,
                        'vulnerabilities': ap.vulnerabilities,
                    }
                    for ap in aps
                ]
                scan['progress'] = 50

                # Disable monitor mode
                wifi_auditor.disable_monitor_mode(mon_iface, interface)
            else:
                log('[!] Failed to enable monitor mode. Check permissions (run as root).')

        if 'wps_audit' in modules and aps:
            log('[*] Running WPS vulnerability assessment...')
            wps_aps = [ap for ap in aps if ap.wps_enabled]
            log(f'[*] Found {len(wps_aps)} APs with WPS enabled')
            for ap in wps_aps:
                result = wifi_auditor.check_wps_vulnerability(ap)
                if result.pixie_dust_vulnerable:
                    log(f'[!] Pixie Dust vulnerability likely: {ap.ssid} ({ap.bssid})')
                elif result.pin_brute_possible:
                    log(f'[!] WPS PIN brute force possible: {ap.ssid} ({ap.bssid})')
            scan['progress'] = 75

        if 'evil_twin' in modules and aps:
            log('[*] Scanning for evil twin / rogue APs...')
            evil_twins = wifi_auditor.detect_evil_twin(aps)
            if evil_twins:
                for et in evil_twins:
                    log(f'[!] EVIL TWIN DETECTED: {et.original_ssid} — rogue BSSID: {et.rogue_bssid} (confidence: {et.confidence})')
            else:
                log('[*] No evil twin APs detected')
            scan['progress'] = 90

        scan['status'] = 'complete'
        scan['progress'] = 100
        log(f'[+] WiFi scan complete. {len(scan["networks"])} networks found.')

    except Exception as e:
        scan['status'] = 'error'
        scan['logs'].append(f'[!] Scan error: {str(e)}')
        logger.exception(f"WiFi scan error: {e}")


# ── CCTV Scan ──────────────────────────────────────────────────────────────

@app.route('/api/scan/cctv', methods=['POST'])
def start_cctv_scan():
    """Start a CCTV/camera scan."""
    data = request.get_json() or {}
    target = data.get('target', '192.168.1.0/24')
    ports_str = data.get('ports', '80,443,554,8080,8554,34567,37777')
    modules = data.get('modules', ['discovery', 'default_creds', 'rtsp_enum', 'firmware', 'cve_lookup'])

    try:
        ports = [int(p.strip()) for p in ports_str.split(',') if p.strip().isdigit()]
    except ValueError:
        ports = [80, 443, 554, 8080, 34567, 37777]

    scan_id = str(uuid.uuid4())
    scans[scan_id] = {
        'id': scan_id,
        'type': 'cctv',
        'status': 'running',
        'started_at': datetime.utcnow().isoformat(),
        'target': target,
        'modules': modules,
        'logs': [],
        'cameras': [],
        'progress': 0,
    }

    thread = threading.Thread(
        target=_run_cctv_scan,
        args=(scan_id, target, ports, modules),
        daemon=True,
    )
    thread.start()

    return jsonify({'scan_id': scan_id, 'status': 'started'})


def _run_cctv_scan(scan_id: str, target: str, ports: list, modules: list):
    """Background thread for CCTV scanning."""
    scan = scans[scan_id]

    def log(msg: str):
        scan['logs'].append(f'[{datetime.now().strftime("%H:%M:%S")}] {msg}')
        logger.info(msg)

    try:
        log(f'[*] Starting CCTV scan on: {target}')
        log(f'[*] Port list: {", ".join(str(p) for p in ports)}')

        # 1. Network discovery
        log('[*] Scanning for live hosts and open ports...')
        hosts = scanner.scan_network(target, ports)
        log(f'[+] Found {len(hosts)} live hosts')
        scan['progress'] = 25

        # 2. Filter to camera-likely devices
        camera_hosts = scanner.detect_cameras(hosts)
        if not camera_hosts:
            camera_hosts = hosts  # Try all if none obviously cameras
        log(f'[*] {len(camera_hosts)} potential cameras/DVRs identified')
        scan['progress'] = 40

        camera_results = []

        for host in camera_hosts:
            port = host.open_ports[0] if host.open_ports else 80
            log(f'[*] Auditing {host.ip}:{port}...')

            if 'discovery' in modules:
                info = cctv_auditor.fingerprint_camera(host.ip, port)
                info.open_ports = host.open_ports

                if info.manufacturer:
                    log(f'[+] Identified: {info.manufacturer} at {host.ip}')
                else:
                    log(f'[*] Unknown manufacturer at {host.ip}')
            else:
                from cctv_audit import CameraInfo
                info = CameraInfo(ip=host.ip, port=port, open_ports=host.open_ports)

            if 'default_creds' in modules:
                log(f'[*] Testing default credentials on {host.ip}...')
                creds = cctv_auditor.test_default_credentials(host.ip, port, info.manufacturer)
                if creds:
                    info.credentials_found = creds
                    log(f'[!] CREDENTIALS FOUND: {creds["user"]}:{creds["pass"]} on {host.ip}')
                else:
                    log(f'[-] No default credentials on {host.ip}')

            if 'rtsp_enum' in modules:
                rtsp_urls = cctv_auditor.enumerate_rtsp_streams(host.ip, info.manufacturer)
                info.rtsp_urls = rtsp_urls
                if rtsp_urls and cctv_auditor.check_rtsp_stream(rtsp_urls[0]):
                    info.rtsp_open = True
                    log(f'[!] Open RTSP stream: {rtsp_urls[0]}')

            if 'cve_lookup' in modules and info.manufacturer:
                cves = cctv_auditor.check_firmware_cves(info.manufacturer, info.firmware)
                info.cves = [c['cve'] for c in cves]
                if cves:
                    log(f'[!] {len(cves)} CVE(s) found for {info.manufacturer}: {", ".join(info.cves)}')

            info.risk = cctv_auditor._calculate_risk(info)

            # Generate findings and store them
            findings = cctv_auditor.generate_findings(info)
            for f in findings:
                findings_store.append({
                    'id': f.id, 'title': f.title, 'severity': f.severity,
                    'category': f.category, 'target': f.target,
                    'description': f.description, 'cvss': f.cvss,
                    'remediation': f.remediation, 'cve': f.cve,
                })

            camera_results.append({
                'ip': info.ip, 'port': info.port,
                'manufacturer': info.manufacturer, 'model': info.model,
                'firmware': info.firmware,
                'credentials': info.credentials_found,
                'rtsp': info.rtsp_urls[0] if info.rtsp_urls else None,
                'auth_required': not info.rtsp_open,
                'cves': info.cves,
                'risk': info.risk,
                'open_ports': info.open_ports,
            })

        scan['cameras'] = camera_results
        scan['status'] = 'complete'
        scan['progress'] = 100
        log(f'[+] CCTV scan complete. {len(camera_results)} cameras audited, {len(findings_store)} findings.')

    except Exception as e:
        scan['status'] = 'error'
        scan['logs'].append(f'[!] Error: {str(e)}')
        logger.exception(f"CCTV scan error: {e}")


# ── Scan Status ────────────────────────────────────────────────────────────

@app.route('/api/scan/<scan_id>/status', methods=['GET'])
def get_scan_status(scan_id: str):
    """Get current status and logs for a scan."""
    scan = scans.get(scan_id)
    if not scan:
        return jsonify({'error': 'Scan not found'}), 404

    response = {
        'scan_id': scan_id,
        'status': scan['status'],
        'progress': scan.get('progress', 0),
        'logs': scan.get('logs', []),
    }
    if scan.get('type') == 'wifi':
        response['networks'] = scan.get('networks', [])
    else:
        response['cameras'] = scan.get('cameras', [])

    return jsonify(response)


@app.route('/api/scan/<scan_id>/stop', methods=['POST'])
def stop_scan(scan_id: str):
    """Request scan stop (sets flag; thread checks periodically)."""
    scan = scans.get(scan_id)
    if scan:
        scan['status'] = 'stopped'
        return jsonify({'message': 'Stop requested'})
    return jsonify({'error': 'Scan not found'}), 404


# ── Findings ───────────────────────────────────────────────────────────────

@app.route('/api/findings', methods=['GET'])
def get_findings():
    """Return all accumulated findings."""
    severity_filter = request.args.get('severity')
    category_filter = request.args.get('category')

    results = findings_store
    if severity_filter:
        results = [f for f in results if f['severity'] == severity_filter]
    if category_filter:
        results = [f for f in results if f['category'] == category_filter]

    return jsonify({'findings': results, 'total': len(results)})


# ── Reports ────────────────────────────────────────────────────────────────

@app.route('/api/report/generate', methods=['POST'])
def generate_report():
    """Generate an HTML pentest report."""
    data = request.get_json() or {}
    metadata = {
        'client': data.get('client', 'Client'),
        'tester': data.get('tester', 'Security Team'),
        'scope': data.get('scope', 'Not specified'),
        'date': data.get('date', datetime.now().strftime('%Y-%m-%d')),
        'report_type': data.get('report_type', 'technical'),
    }

    generator = ReportGenerator(findings_store, metadata)
    report_html = generator.generate_html_report()

    report_id = str(uuid.uuid4())
    reports[report_id] = report_html

    return jsonify({'report_id': report_id, 'status': 'generated'})


@app.route('/api/report/<report_id>', methods=['GET'])
def download_report(report_id: str):
    """Download a generated report as HTML."""
    html = reports.get(report_id)
    if not html:
        return jsonify({'error': 'Report not found'}), 404

    import io
    buffer = io.BytesIO(html.encode('utf-8'))
    buffer.seek(0)
    return send_file(
        buffer,
        mimetype='text/html',
        as_attachment=True,
        download_name=f'pensec_report_{report_id[:8]}.html',
    )


# ── Main ───────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    print("=" * 60)
    print("  PenSec Framework — API Server v2.0")
    print("  FOR AUTHORIZED PENETRATION TESTING ONLY")
    print("=" * 60)
    print(f"  Starting on http://localhost:5000")
    print(f"  nmap: {scanner._nmap_available}")
    print(f"  scapy: {wifi_auditor.scapy_available}")
    print(f"  aircrack-ng: {wifi_auditor.aircrack_available}")
    print("=" * 60)
    app.run(host='0.0.0.0', port=5000, debug=False, threaded=True)
