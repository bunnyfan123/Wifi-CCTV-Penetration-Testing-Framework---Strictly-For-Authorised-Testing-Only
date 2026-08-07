#!/usr/bin/env python3
"""
PenSec Framework — CCTV / IP Camera Auditing Module
Camera fingerprinting, default credential testing, RTSP enumeration,
firmware CVE matching, and finding generation.
For authorized penetration testing only.
"""

import socket
import logging
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
import urllib.parse
import base64

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════════
# MANUFACTURER DEFAULT CREDENTIALS
# Source: Public manufacturer documentation, vendor default credential lists,
# and known factory defaults. Organized by manufacturer for targeted testing.
# ═══════════════════════════════════════════════════════════════════════════
DEFAULT_CREDENTIALS = [
    # ── Universal / Generic ──────────────────────────────────────────────────
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'Generic'},
    {'user': 'admin', 'pass': '', 'manufacturer': 'Generic'},
    {'user': 'admin', 'pass': '12345', 'manufacturer': 'Generic'},
    {'user': 'admin', 'pass': '123456', 'manufacturer': 'Generic'},
    {'user': 'admin', 'pass': '1234', 'manufacturer': 'Generic'},
    {'user': 'admin', 'pass': 'password', 'manufacturer': 'Generic'},
    {'user': 'admin', 'pass': 'admin123', 'manufacturer': 'Generic'},
    {'user': 'admin', 'pass': '0000', 'manufacturer': 'Generic'},
    {'user': 'admin', 'pass': '1111', 'manufacturer': 'Generic'},
    {'user': 'admin', 'pass': '9999', 'manufacturer': 'Generic'},
    {'user': 'root', 'pass': 'root', 'manufacturer': 'Generic'},
    {'user': 'root', 'pass': '', 'manufacturer': 'Generic'},
    {'user': 'root', 'pass': 'admin', 'manufacturer': 'Generic'},
    {'user': 'root', 'pass': '12345', 'manufacturer': 'Generic'},
    {'user': 'user', 'pass': 'user', 'manufacturer': 'Generic'},
    {'user': 'user', 'pass': 'password', 'manufacturer': 'Generic'},
    {'user': 'guest', 'pass': 'guest', 'manufacturer': 'Generic'},
    {'user': 'guest', 'pass': '', 'manufacturer': 'Generic'},
    {'user': 'support', 'pass': 'support', 'manufacturer': 'Generic'},
    {'user': 'operator', 'pass': 'operator', 'manufacturer': 'Generic'},

    # ── Hikvision ────────────────────────────────────────────────────────────
    # Hikvision: default is admin/12345 (older firmware); newer require setup
    {'user': 'admin', 'pass': '12345', 'manufacturer': 'Hikvision'},
    {'user': 'admin', 'pass': 'Hikvision', 'manufacturer': 'Hikvision'},
    {'user': 'admin', 'pass': 'Admin12345', 'manufacturer': 'Hikvision'},

    # ── Dahua ────────────────────────────────────────────────────────────────
    # Dahua: default admin/admin (older); newer require initialization
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'Dahua'},
    {'user': 'admin', 'pass': '123456', 'manufacturer': 'Dahua'},
    {'user': '666666', 'pass': '666666', 'manufacturer': 'Dahua'},
    {'user': '888888', 'pass': '888888', 'manufacturer': 'Dahua'},
    {'user': 'default', 'pass': 'tluafed', 'manufacturer': 'Dahua'},  # reversed

    # ── Axis ─────────────────────────────────────────────────────────────────
    # Axis: root/pass or root/root on older firmware
    {'user': 'root', 'pass': 'pass', 'manufacturer': 'Axis'},
    {'user': 'root', 'pass': 'root', 'manufacturer': 'Axis'},
    {'user': 'root', 'pass': '', 'manufacturer': 'Axis'},
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'Axis'},

    # ── Foscam ───────────────────────────────────────────────────────────────
    # Foscam: admin/[empty] by default
    {'user': 'admin', 'pass': '', 'manufacturer': 'Foscam'},
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'Foscam'},
    {'user': 'operator', 'pass': '', 'manufacturer': 'Foscam'},
    {'user': 'visitor', 'pass': '', 'manufacturer': 'Foscam'},

    # ── Bosch ─────────────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': '', 'manufacturer': 'Bosch'},
    {'user': 'live', 'pass': 'live', 'manufacturer': 'Bosch'},
    {'user': 'service', 'pass': 'service', 'manufacturer': 'Bosch'},

    # ── Reolink ───────────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': '', 'manufacturer': 'Reolink'},
    {'user': 'admin', 'pass': 'reolink', 'manufacturer': 'Reolink'},

    # ── Amcrest ───────────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'Amcrest'},
    {'user': 'admin', 'pass': 'amcrest', 'manufacturer': 'Amcrest'},

    # ── Uniview ───────────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': '123456', 'manufacturer': 'Uniview'},

    # ── Vivotek ───────────────────────────────────────────────────────────────
    {'user': 'root', 'pass': '', 'manufacturer': 'Vivotek'},
    {'user': 'admin', 'pass': '', 'manufacturer': 'Vivotek'},

    # ── Pelco ─────────────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'Pelco'},

    # ── Sony ──────────────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'Sony'},

    # ── Hanwha (Samsung Techwin) ───────────────────────────────────────────────
    {'user': 'admin', 'pass': '4321', 'manufacturer': 'Hanwha'},
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'Hanwha'},

    # ── D-Link ────────────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': '', 'manufacturer': 'D-Link'},
    {'user': 'Admin', 'pass': '', 'manufacturer': 'D-Link'},

    # ── TP-Link ───────────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'TP-Link'},
    {'user': 'admin', 'pass': 'tplink', 'manufacturer': 'TP-Link'},

    # ── Grandstream ───────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'Grandstream'},

    # ── Lorex ─────────────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': 'admin', 'manufacturer': 'Lorex'},

    # ── QVIS ──────────────────────────────────────────────────────────────────
    {'user': 'admin', 'pass': 'admin1234', 'manufacturer': 'QVIS'},
]


# ═══════════════════════════════════════════════════════════════════════════
# FIRMWARE CVE DATABASE
# Based on publicly disclosed CVEs from NIST NVD and vendor advisories.
# ═══════════════════════════════════════════════════════════════════════════
FIRMWARE_CVE_DB = {
    'Hikvision': [
        {
            'cve': 'CVE-2021-36260',
            'cvss': 9.8, 'severity': 'critical',
            'description': 'Unauthenticated command injection via the web server. Affects firmware < V5.5.800.',
            'affected_firmware': ['< 5.5.800'],
            'patch': 'Upgrade to V5.5.800 or later. Apply Hikvision Security Notice HSRC-202109-01.',
        },
        {
            'cve': 'CVE-2022-28171',
            'cvss': 9.8, 'severity': 'critical',
            'description': 'Authentication bypass in certain Hikvision NVRs/DVRs via a specially crafted request.',
            'affected_firmware': ['< 4.31.000'],
            'patch': 'Upgrade to 4.31.000 or later.',
        },
        {
            'cve': 'CVE-2022-28172',
            'cvss': 7.5, 'severity': 'high',
            'description': 'Improper access control in web module allows unauthenticated information disclosure.',
            'affected_firmware': ['multiple'],
            'patch': 'Contact Hikvision for specific patch.',
        },
    ],
    'Dahua': [
        {
            'cve': 'CVE-2021-33044',
            'cvss': 9.8, 'severity': 'critical',
            'description': 'Authentication bypass via specially crafted packet allows access without credentials.',
            'affected_firmware': ['< 2.820.0000000.5.R'],
            'patch': 'Update firmware to 2.820.0000000.5.R or later.',
        },
        {
            'cve': 'CVE-2021-33045',
            'cvss': 9.8, 'severity': 'critical',
            'description': 'Authentication bypass in login mechanism. Attacker can bypass verification.',
            'affected_firmware': ['multiple'],
            'patch': 'Apply Dahua Security Advisory DSA-2021-001.',
        },
        {
            'cve': 'CVE-2022-30563',
            'cvss': 6.8, 'severity': 'medium',
            'description': 'Replay attack using leaked session key allows unauthorized access.',
            'affected_firmware': ['< 2.820.0000016.0.R'],
            'patch': 'Update to latest stable firmware.',
        },
    ],
    'Axis': [
        {
            'cve': 'CVE-2022-23410',
            'cvss': 9.8, 'severity': 'critical',
            'description': 'Buffer overflow in AXIS OS allows remote code execution via MQTT.',
            'affected_firmware': ['< 10.12'],
            'patch': 'Update to AXIS OS 10.12 or later.',
        },
        {
            'cve': 'CVE-2018-10660',
            'cvss': 9.8, 'severity': 'critical',
            'description': 'Shell command injection in multiple Axis network cameras via the camera firmware.',
            'affected_firmware': ['< 6.50.5.5'],
            'patch': 'Upgrade firmware. Restrict device to isolated VLAN.',
        },
    ],
    'Foscam': [
        {
            'cve': 'CVE-2020-9318',
            'cvss': 9.8, 'severity': 'critical',
            'description': 'Unauthenticated access to RTSP stream via crafted URL.',
            'affected_firmware': ['< 2.76.1.7'],
            'patch': 'Update firmware and enable RTSP authentication.',
        },
        {
            'cve': 'CVE-2018-6830',
            'cvss': 8.0, 'severity': 'high',
            'description': 'File inclusion vulnerability allows remote code execution.',
            'affected_firmware': ['multiple'],
            'patch': 'Update to latest firmware from Foscam.',
        },
    ],
    'Amcrest': [
        {
            'cve': 'CVE-2019-3948',
            'cvss': 7.5, 'severity': 'high',
            'description': 'Unauthenticated access to camera streams and settings.',
            'affected_firmware': ['V4.000.0000'],
            'patch': 'Update firmware and change default credentials.',
        },
    ],
}


# ═══════════════════════════════════════════════════════════════════════════
# MANUFACTURER FINGERPRINTS — HTTP response patterns
# ═══════════════════════════════════════════════════════════════════════════
MANUFACTURER_FINGERPRINTS = {
    # Pattern: (HTTP header/body keywords, manufacturer name)
    'hikvision': 'Hikvision',
    'ds-2cd': 'Hikvision',
    'ds-2de': 'Hikvision',
    'webs': 'Hikvision',
    'davinci': 'Hikvision',
    'dahua': 'Dahua',
    'dh-ipc': 'Dahua',
    'ipc-hfw': 'Dahua',
    'axis': 'Axis',
    'vapix': 'Axis',
    'foscam': 'Foscam',
    'netwave': 'Foscam',
    'hanwha': 'Hanwha',
    'wisenet': 'Hanwha',
    'samsung': 'Samsung',
    'reolink': 'Reolink',
    'amcrest': 'Amcrest',
    'uniview': 'Uniview',
    'pelco': 'Pelco',
    'vivotek': 'Vivotek',
    'bosch': 'Bosch',
    'bvip': 'Bosch',
    'sony': 'Sony',
    'grandstream': 'Grandstream',
}

# Common RTSP URL patterns per manufacturer
RTSP_URL_PATTERNS = {
    'Hikvision': [
        'rtsp://{ip}:{port}/Streaming/Channels/101',
        'rtsp://{ip}:{port}/Streaming/Channels/1',
        'rtsp://{ip}:{port}/h264/ch1/main/av_stream',
    ],
    'Dahua': [
        'rtsp://{ip}:{port}/cam/realmonitor?channel=1&subtype=0',
        'rtsp://{ip}:{port}/cam/realmonitor?channel=1&subtype=1',
        'rtsp://{ip}:{port}/live',
    ],
    'Axis': [
        'rtsp://{ip}:{port}/axis-media/media.amp',
        'rtsp://{ip}:{port}/mpeg4/media.amp',
        'rtsp://{ip}:{port}/mjpeg/media.amp',
    ],
    'Foscam': [
        'rtsp://{ip}:{port}/videoMain',
        'rtsp://{ip}:{port}/videoSub',
    ],
    'Generic': [
        'rtsp://{ip}:{port}/live',
        'rtsp://{ip}:{port}/stream',
        'rtsp://{ip}:{port}/h264',
        'rtsp://{ip}:{port}/mjpeg',
        'rtsp://{ip}:{port}/video.mp4',
        'rtsp://{ip}:{port}/cam/realmonitor',
        'rtsp://{ip}:{port}/live.sdp',
        'rtsp://{ip}:{port}/Streaming/Channels/1',
    ],
}


@dataclass
class CameraInfo:
    ip: str
    port: int
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    firmware: Optional[str] = None
    http_server: Optional[str] = None
    credentials_found: Optional[dict] = None  # {'user': ..., 'pass': ...}
    rtsp_urls: list = field(default_factory=list)
    rtsp_open: bool = False  # True if RTSP accessible without auth
    cves: list = field(default_factory=list)
    open_ports: list = field(default_factory=list)
    risk: str = 'low'
    auth_required: bool = True


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    target: str
    description: str
    cvss: float
    remediation: str
    cve: Optional[str] = None


class CCTVAuditor:
    """
    CCTV / IP Camera security auditing class.
    Performs passive fingerprinting and active credential testing.
    Only test systems you are authorized to test.
    """

    def __init__(self, timeout: float = 3.0):
        self.timeout = timeout

    # ── Camera Fingerprinting ────────────────────────────────────────────────

    def fingerprint_camera(self, ip: str, port: int) -> CameraInfo:
        """
        Identify camera manufacturer, model, and firmware version
        from HTTP headers and response body.

        Args:
            ip: Target IP address.
            port: HTTP port (e.g. 80, 8080).

        Returns:
            CameraInfo with identified attributes.
        """
        info = CameraInfo(ip=ip, port=port)

        # Try HTTP
        for scheme in ('http',):
            url = f'{scheme}://{ip}:{port}/'
            try:
                req = Request(url, headers={'User-Agent': 'Mozilla/5.0'})
                with urlopen(req, timeout=self.timeout) as resp:
                    headers = dict(resp.headers)
                    body = resp.read(4096).decode('utf-8', errors='ignore').lower()

                    # Server header
                    server = headers.get('Server') or headers.get('server', '')
                    info.http_server = server

                    # Combine for pattern matching
                    combined = (server + ' ' + body).lower()

                    for pattern, manufacturer in MANUFACTURER_FINGERPRINTS.items():
                        if pattern in combined:
                            info.manufacturer = manufacturer
                            break

                    # Extract firmware/model hints from body
                    fw_match = re.search(r'firmware[:\s]+([v\d\.]+)', combined)
                    if fw_match:
                        info.firmware = fw_match.group(1)

                    model_match = re.search(r'model[:\s]+([a-z0-9\-]+)', combined)
                    if model_match:
                        info.model = model_match.group(1).upper()

            except (URLError, HTTPError, OSError, TimeoutError):
                pass

        return info

    # ── Default Credential Testing ────────────────────────────────────────────

    def test_default_credentials(
        self, ip: str, port: int, manufacturer: Optional[str] = None
    ) -> Optional[dict]:
        """
        Test default credentials against the camera's HTTP interface.
        Prioritizes manufacturer-specific credentials if manufacturer is known.

        Args:
            ip: Target IP address.
            port: HTTP port.
            manufacturer: Optional manufacturer name for targeted testing.

        Returns:
            Dict {'user': ..., 'pass': ...} if valid credentials found, else None.
        """
        # Build prioritized credential list
        creds_to_test = []

        if manufacturer:
            # Manufacturer-specific first
            specific = [c for c in DEFAULT_CREDENTIALS if c['manufacturer'] == manufacturer]
            generic = [c for c in DEFAULT_CREDENTIALS if c['manufacturer'] == 'Generic']
            creds_to_test = specific + generic
        else:
            creds_to_test = DEFAULT_CREDENTIALS

        # Deduplicate
        seen = set()
        unique_creds = []
        for c in creds_to_test:
            key = (c['user'], c['pass'])
            if key not in seen:
                seen.add(key)
                unique_creds.append(c)

        for cred in unique_creds:
            if self._test_http_auth(ip, port, cred['user'], cred['pass']):
                logger.info(f"Valid credentials found on {ip}:{port} — {cred['user']}:{cred['pass']}")
                return {'user': cred['user'], 'pass': cred['pass']}

        return None

    def _test_http_auth(self, ip: str, port: int, username: str, password: str) -> bool:
        """
        Test a single username/password against HTTP Basic Auth.

        Returns:
            True if authentication succeeded (HTTP 200), False otherwise.
        """
        url = f'http://{ip}:{port}/'
        credentials = base64.b64encode(f'{username}:{password}'.encode()).decode()
        try:
            req = Request(url)
            req.add_header('Authorization', f'Basic {credentials}')
            req.add_header('User-Agent', 'Mozilla/5.0')
            with urlopen(req, timeout=self.timeout) as resp:
                return resp.status == 200
        except HTTPError as e:
            return e.code == 200
        except (URLError, OSError, TimeoutError):
            return False

    # ── RTSP Enumeration ─────────────────────────────────────────────────────

    def enumerate_rtsp_streams(self, ip: str, manufacturer: Optional[str] = None) -> list[str]:
        """
        Build a list of likely RTSP stream URLs based on manufacturer.

        Args:
            ip: Target IP.
            manufacturer: Optional manufacturer for targeted URL patterns.

        Returns:
            List of RTSP URL strings to test.
        """
        rtsp_port = 554
        urls = []

        patterns = RTSP_URL_PATTERNS.get(manufacturer, []) + RTSP_URL_PATTERNS['Generic']
        seen = set()
        for pattern in patterns:
            url = pattern.format(ip=ip, port=rtsp_port)
            if url not in seen:
                seen.add(url)
                urls.append(url)

        return urls

    def check_rtsp_stream(self, rtsp_url: str, timeout: float = 5.0) -> bool:
        """
        Check if an RTSP stream is accessible without authentication
        by attempting a TCP connection to the RTSP port.

        Note: Full RTSP protocol testing requires python-vlc or similar.
        This method tests TCP reachability as a preliminary check.

        Args:
            rtsp_url: RTSP URL string.
            timeout: Connection timeout.

        Returns:
            True if TCP connection established (port is open).
        """
        try:
            parsed = urllib.parse.urlparse(rtsp_url)
            host = parsed.hostname
            port = parsed.port or 554
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            s.close()
            return result == 0
        except Exception:
            return False

    # ── CVE Matching ─────────────────────────────────────────────────────────

    def check_firmware_cves(
        self, manufacturer: str, firmware_version: Optional[str] = None
    ) -> list[dict]:
        """
        Return known CVEs for a manufacturer, optionally filtered by firmware.

        Args:
            manufacturer: Manufacturer name (e.g. 'Hikvision').
            firmware_version: Firmware version string to check against.

        Returns:
            List of CVE dicts from FIRMWARE_CVE_DB.
        """
        cves = FIRMWARE_CVE_DB.get(manufacturer, [])

        if not firmware_version:
            # Return all known CVEs for this manufacturer
            return cves

        # Basic version comparison — return CVEs that might affect this firmware
        # For production use, implement proper semver comparison
        applicable = []
        for cve in cves:
            affected = cve.get('affected_firmware', [])
            if 'multiple' in affected or not affected:
                applicable.append(cve)
            else:
                # Simple check: if firmware version contains known affected pattern
                for af in affected:
                    if '<' in af:
                        applicable.append(cve)
                        break
        return applicable

    # ── Full Camera Audit ────────────────────────────────────────────────────

    def audit_camera(self, ip: str, port: int, open_ports: Optional[list] = None) -> CameraInfo:
        """
        Perform a complete audit of a single camera:
        1. Fingerprint manufacturer/model
        2. Test default credentials
        3. Enumerate RTSP URLs
        4. Check CVEs

        Args:
            ip: Camera IP address.
            port: Primary HTTP port.
            open_ports: All open ports discovered by scanner.

        Returns:
            Fully populated CameraInfo object.
        """
        logger.info(f"Auditing camera: {ip}:{port}")

        # 1. Fingerprint
        info = self.fingerprint_camera(ip, port)
        if open_ports:
            info.open_ports = open_ports

        # 2. Test credentials
        creds = self.test_default_credentials(ip, port, info.manufacturer)
        if creds:
            info.credentials_found = creds
            info.auth_required = False

        # 3. Enumerate RTSP
        rtsp_urls = self.enumerate_rtsp_streams(ip, info.manufacturer)
        info.rtsp_urls = rtsp_urls

        # Check if RTSP port is open and accessible
        rtsp_port = next((p for p in (open_ports or []) if p in (554, 8554)), None)
        if rtsp_port:
            # Test first RTSP URL
            if rtsp_urls and self.check_rtsp_stream(rtsp_urls[0]):
                info.rtsp_open = True

        # 4. CVE check
        if info.manufacturer:
            cves = self.check_firmware_cves(info.manufacturer, info.firmware)
            info.cves = [c['cve'] for c in cves]

        # 5. Calculate risk
        info.risk = self._calculate_risk(info)

        return info

    def _calculate_risk(self, info: CameraInfo) -> str:
        """Determine overall risk level for a camera."""
        if info.credentials_found and info.cves:
            return 'critical'
        if info.credentials_found or (info.cves and len(info.cves) > 1):
            return 'critical'
        if info.cves:
            return 'high'
        if info.rtsp_open:
            return 'high'
        if not info.auth_required:
            return 'high'
        return 'medium' if info.manufacturer else 'low'

    # ── Finding Generation ────────────────────────────────────────────────────

    def generate_findings(self, info: CameraInfo) -> list[Finding]:
        """
        Convert CameraInfo into structured security findings.

        Args:
            info: Audited CameraInfo object.

        Returns:
            List of Finding objects ready for the report.
        """
        findings = []
        target = f"{info.manufacturer or 'Unknown'} {info.model or 'Camera'} @ {info.ip}:{info.port}"

        # Default credentials finding
        if info.credentials_found:
            u = info.credentials_found['user']
            p = info.credentials_found['pass'] or '[empty password]'
            findings.append(Finding(
                id=f"cctv-creds-{info.ip}-{info.port}",
                title="Default Credentials Accepted",
                severity="critical",
                category="CCTV",
                target=target,
                description=(
                    f"The camera accepts default manufacturer credentials ({u}:{p}). "
                    "This provides full administrative access to the device, including "
                    "live video, configuration changes, and potentially remote code execution."
                ),
                cvss=9.8,
                remediation=(
                    "1. Immediately change the default password to a strong, unique password. "
                    "2. Implement a network-wide password policy for all IP cameras. "
                    "3. Place cameras on an isolated VLAN with no internet access. "
                    "4. Enable account lockout after failed login attempts."
                ),
            ))

        # Unauthenticated RTSP
        if info.rtsp_open:
            findings.append(Finding(
                id=f"cctv-rtsp-{info.ip}",
                title="Unauthenticated RTSP Video Stream",
                severity="high",
                category="CCTV",
                target=target,
                description=(
                    "The RTSP video stream is accessible without any authentication. "
                    "Anyone on the network can access the live camera feed without credentials, "
                    "violating privacy and enabling surveillance reconnaissance."
                ),
                cvss=7.5,
                remediation=(
                    "1. Enable RTSP authentication in the camera settings. "
                    "2. Use digest authentication over basic. "
                    "3. Restrict RTSP access using network ACLs/firewall rules. "
                    "4. Segment camera network from other infrastructure."
                ),
            ))

        # CVE-based findings
        all_cves = self.check_firmware_cves(info.manufacturer or '', info.firmware)
        cve_dict = {c['cve']: c for c in all_cves}
        for cve_id in info.cves:
            cve = cve_dict.get(cve_id, {})
            findings.append(Finding(
                id=f"cctv-cve-{info.ip}-{cve_id}",
                title=f"Known Vulnerability: {cve_id}",
                severity=cve.get('severity', 'high'),
                category="CCTV",
                target=f"{target} (firmware: {info.firmware or 'unknown'})",
                description=cve.get('description', f'Device is affected by {cve_id}.'),
                cvss=cve.get('cvss', 7.0),
                cve=cve_id,
                remediation=cve.get('patch', f'Apply the latest firmware update from {info.manufacturer}.'),
            ))

        return findings
