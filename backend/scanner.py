#!/usr/bin/env python3
"""
PenSec Framework — Network Scanner
Core network discovery and device fingerprinting module.
For authorized penetration testing only.
"""

import socket
import logging
import ipaddress
import threading
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

# Camera-typical ports
CAMERA_PORTS = [80, 443, 554, 8080, 8554, 34567, 37777, 9000, 37778, 8000]

# Port-to-service mapping
PORT_SERVICES = {
    80: 'HTTP', 443: 'HTTPS', 554: 'RTSP', 8080: 'HTTP-Alt',
    8554: 'RTSP-Alt', 34567: 'DVR', 37777: 'Dahua', 9000: 'Management',
    23: 'Telnet', 2323: 'Telnet-Alt', 22: 'SSH', 21: 'FTP',
}

# Manufacturer detection via HTTP response patterns
MANUFACTURER_HINTS = {
    'hikvision': 'Hikvision',
    'ds-2': 'Hikvision',
    'dahua': 'Dahua',
    'dh-': 'Dahua',
    'axis': 'Axis',
    'vapix': 'Axis',
    'foscam': 'Foscam',
    'hanwha': 'Hanwha',
    'samsung': 'Samsung/Hanwha',
    'bosch': 'Bosch',
    'reolink': 'Reolink',
    'amcrest': 'Amcrest',
    'uniview': 'Uniview',
    'pelco': 'Pelco',
    'vivotek': 'Vivotek',
    'sony': 'Sony',
}


@dataclass
class HostResult:
    ip: str
    open_ports: list = field(default_factory=list)
    hostname: Optional[str] = None
    manufacturer: Optional[str] = None
    device_type: Optional[str] = None
    is_camera: bool = False
    services: dict = field(default_factory=dict)
    raw_banners: dict = field(default_factory=dict)


class NetworkScanner:
    """
    Core network scanner. Uses python-nmap if available,
    falls back to socket-based scanning.
    """

    def __init__(self, timeout: float = 1.5, max_threads: int = 100):
        self.timeout = timeout
        self.max_threads = max_threads
        self._nmap_available = self._check_nmap()

    def _check_nmap(self) -> bool:
        try:
            import nmap  # noqa
            return True
        except ImportError:
            logger.info("python-nmap not available; using socket scanner")
            return False

    # ── Public Methods ──────────────────────────────────────────────────────

    def scan_network(self, cidr: str, ports: Optional[list] = None) -> list[HostResult]:
        """
        Scan a CIDR range and return live hosts with open ports.

        Args:
            cidr: Network range in CIDR notation, e.g. '192.168.1.0/24'
            ports: List of port numbers to scan. Defaults to CAMERA_PORTS.

        Returns:
            List of HostResult objects for responding hosts.
        """
        if ports is None:
            ports = CAMERA_PORTS

        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError as e:
            logger.error(f"Invalid CIDR: {cidr} — {e}")
            return []

        if self._nmap_available:
            return self._nmap_scan(cidr, ports)
        return self._socket_scan(list(network.hosts()), ports)

    def fingerprint_device(self, host: HostResult) -> HostResult:
        """
        Attempt to identify device manufacturer and type from banners/headers.

        Args:
            host: HostResult to fingerprint in place.

        Returns:
            Updated HostResult with manufacturer and device_type fields set.
        """
        for port in host.open_ports:
            banner = self._grab_banner(host.ip, port)
            if banner:
                host.raw_banners[port] = banner
                manufacturer = self._identify_manufacturer(banner)
                if manufacturer and not host.manufacturer:
                    host.manufacturer = manufacturer

        # Determine device type
        camera_ports = set(host.open_ports) & {554, 8554, 34567, 37777, 8000}
        if camera_ports:
            host.device_type = 'IP Camera / DVR'
            host.is_camera = True
        elif 22 in host.open_ports:
            host.device_type = 'Network Device'
        elif 80 in host.open_ports or 443 in host.open_ports:
            host.device_type = 'Web Device'

        return host

    def detect_cameras(self, hosts: list[HostResult]) -> list[HostResult]:
        """Filter and return only likely camera/DVR devices."""
        return [h for h in hosts if h.is_camera or
                bool(set(h.open_ports) & {554, 8554, 34567, 37777})]

    def scan_and_fingerprint(self, cidr: str, ports: Optional[list] = None) -> list[HostResult]:
        """Convenience method: scan network and fingerprint all live hosts."""
        hosts = self.scan_network(cidr, ports)
        fingerprinted = []
        for host in hosts:
            fingerprinted.append(self.fingerprint_device(host))
        return fingerprinted

    # ── Private Methods ─────────────────────────────────────────────────────

    def _nmap_scan(self, cidr: str, ports: list) -> list[HostResult]:
        """Scan using python-nmap for accurate OS/service detection."""
        import nmap
        nm = nmap.PortScanner()
        port_str = ','.join(str(p) for p in ports)
        logger.info(f"nmap scan: {cidr} ports={port_str}")

        try:
            nm.scan(hosts=cidr, ports=port_str, arguments='-sV -T4 --open')
        except Exception as e:
            logger.error(f"nmap scan failed: {e}")
            return []

        results = []
        for ip in nm.all_hosts():
            if nm[ip].state() != 'up':
                continue
            open_ports = []
            services = {}
            for proto in nm[ip].all_protocols():
                for port, data in nm[ip][proto].items():
                    if data['state'] == 'open':
                        open_ports.append(port)
                        services[port] = {
                            'name': data.get('name', ''),
                            'product': data.get('product', ''),
                            'version': data.get('version', ''),
                        }
            if open_ports:
                results.append(HostResult(
                    ip=ip,
                    open_ports=sorted(open_ports),
                    services=services,
                ))
        return results

    def _socket_scan(self, hosts: list, ports: list) -> list[HostResult]:
        """Fallback socket-based port scanner using threading."""
        results = []
        lock = threading.Lock()

        def scan_host(ip_str: str):
            open_ports = []
            for port in ports:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(self.timeout)
                    if s.connect_ex((ip_str, port)) == 0:
                        open_ports.append(port)
                    s.close()
                except Exception:
                    pass
            if open_ports:
                with lock:
                    results.append(HostResult(
                        ip=ip_str,
                        open_ports=sorted(open_ports),
                        services={p: {'name': PORT_SERVICES.get(p, 'unknown')} for p in open_ports},
                    ))

        threads = []
        for host_ip in hosts:
            ip_str = str(host_ip)
            while threading.active_count() > self.max_threads:
                threading.Event().wait(0.01)
            t = threading.Thread(target=scan_host, args=(ip_str,), daemon=True)
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        return results

    def _grab_banner(self, ip: str, port: int) -> Optional[str]:
        """Attempt to grab HTTP banner / server header."""
        try:
            if port in (80, 8080, 8000):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2.0)
                s.connect((ip, port))
                s.send(b'GET / HTTP/1.0\r\nHost: ' + ip.encode() + b'\r\n\r\n')
                banner = s.recv(1024).decode('utf-8', errors='ignore')
                s.close()
                return banner
        except Exception:
            pass
        return None

    def _identify_manufacturer(self, banner: str) -> Optional[str]:
        """Match banner text against known manufacturer signatures."""
        banner_lower = banner.lower()
        for pattern, manufacturer in MANUFACTURER_HINTS.items():
            if pattern in banner_lower:
                return manufacturer
        return None

    def resolve_hostname(self, ip: str) -> Optional[str]:
        """Attempt reverse DNS lookup."""
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return None
