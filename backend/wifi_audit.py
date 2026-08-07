#!/usr/bin/env python3
"""
PenSec Framework — WiFi Auditing Module
Handles wireless interface management, AP discovery, WPS checks,
evil twin detection, and handshake capture guidance.
For authorized penetration testing only.
"""

import os
import re
import time
import logging
import subprocess
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class AccessPoint:
    ssid: str
    bssid: str
    channel: int
    signal: int  # dBm
    encryption: str  # WEP, WPA, WPA2-PSK, WPA2-Enterprise, WPA3, Open
    wps_enabled: bool = False
    vendor: Optional[str] = None
    clients: int = 0
    frequency: Optional[str] = None
    cipher: Optional[str] = None
    auth: Optional[str] = None
    # Risk assessment
    risk: str = 'low'
    status: str = 'secure'
    vulnerabilities: list = field(default_factory=list)


@dataclass
class WPSResult:
    bssid: str
    ssid: str
    wps_version: Optional[str]
    wps_state: Optional[str]
    locked: bool
    pixie_dust_vulnerable: bool
    pin_brute_possible: bool
    notes: str


@dataclass
class EvilTwinResult:
    original_ssid: str
    original_bssid: str
    rogue_bssid: str
    rogue_channel: int
    confidence: str  # 'high', 'medium', 'low'
    notes: str


class WiFiAuditor:
    """
    WiFi security auditing class.
    Wraps system wireless tools (iw, iwconfig, airmon-ng, airodump-ng)
    and scapy for packet-level operations.
    """

    def __init__(self):
        self.scapy_available = self._check_scapy()
        self.aircrack_available = self._check_aircrack()
        self._monitor_interfaces: list[str] = []

    # ── Interface Management ─────────────────────────────────────────────────

    def list_interfaces(self) -> list[dict]:
        """
        List available wireless interfaces.

        Returns:
            List of dicts with 'name', 'mode', 'phy' keys.
        """
        interfaces = []
        try:
            result = subprocess.run(['iw', 'dev'], capture_output=True, text=True, timeout=5)
            current_iface = None
            for line in result.stdout.splitlines():
                line = line.strip()
                if line.startswith('Interface '):
                    current_iface = {'name': line.split()[1], 'mode': 'managed', 'phy': None}
                    interfaces.append(current_iface)
                elif current_iface and line.startswith('type '):
                    current_iface['mode'] = line.split()[1]
        except (subprocess.SubprocessError, FileNotFoundError):
            # Try iwconfig fallback
            try:
                result = subprocess.run(['iwconfig'], capture_output=True, text=True, timeout=5)
                for line in result.stdout.splitlines():
                    match = re.match(r'^(\w+)\s+IEEE\s+802\.11', line)
                    if match:
                        interfaces.append({'name': match.group(1), 'mode': 'managed', 'phy': None})
            except (subprocess.SubprocessError, FileNotFoundError):
                logger.warning("iw and iwconfig not available")

        return interfaces

    def enable_monitor_mode(self, interface: str) -> tuple[bool, str]:
        """
        Enable monitor mode on the specified interface.

        Args:
            interface: Interface name, e.g. 'wlan0'

        Returns:
            (success, monitor_interface_name)
        """
        # Try airmon-ng first
        if self.aircrack_available:
            try:
                # Kill interfering processes
                subprocess.run(['airmon-ng', 'check', 'kill'], capture_output=True, timeout=10)
                result = subprocess.run(
                    ['airmon-ng', 'start', interface],
                    capture_output=True, text=True, timeout=15
                )
                if result.returncode == 0:
                    # Determine new interface name
                    mon_iface = interface + 'mon'
                    if 'monitor mode' in result.stdout.lower():
                        # Try to find the new name
                        match = re.search(r'monitor mode.+?on\s+(\w+)', result.stdout, re.IGNORECASE)
                        if match:
                            mon_iface = match.group(1)
                    self._monitor_interfaces.append(mon_iface)
                    logger.info(f"Monitor mode enabled: {mon_iface}")
                    return True, mon_iface
            except (subprocess.SubprocessError, FileNotFoundError):
                pass

        # Try iw fallback
        try:
            subprocess.run(['ip', 'link', 'set', interface, 'down'], capture_output=True, timeout=5)
            subprocess.run(['iw', interface, 'set', 'monitor', 'none'], capture_output=True, timeout=5)
            subprocess.run(['ip', 'link', 'set', interface, 'up'], capture_output=True, timeout=5)
            self._monitor_interfaces.append(interface)
            return True, interface
        except (subprocess.SubprocessError, FileNotFoundError) as e:
            logger.error(f"Failed to enable monitor mode: {e}")
            return False, interface

    def disable_monitor_mode(self, monitor_interface: str, original_interface: Optional[str] = None):
        """Restore interface to managed mode."""
        if self.aircrack_available:
            try:
                subprocess.run(['airmon-ng', 'stop', monitor_interface], capture_output=True, timeout=10)
                return
            except (subprocess.SubprocessError, FileNotFoundError):
                pass
        try:
            target = original_interface or monitor_interface.replace('mon', '')
            subprocess.run(['ip', 'link', 'set', monitor_interface, 'down'], capture_output=True, timeout=5)
            subprocess.run(['iw', monitor_interface, 'set', 'managed'], capture_output=True, timeout=5)
            subprocess.run(['ip', 'link', 'set', target, 'up'], capture_output=True, timeout=5)
        except (subprocess.SubprocessError, FileNotFoundError):
            pass
        if monitor_interface in self._monitor_interfaces:
            self._monitor_interfaces.remove(monitor_interface)

    # ── AP Discovery ─────────────────────────────────────────────────────────

    def scan_aps(self, interface: str, timeout: int = 30) -> list[AccessPoint]:
        """
        Discover nearby access points.
        Tries airodump-ng, then falls back to scapy, then iwlist.

        Args:
            interface: Monitor-mode interface name.
            timeout: Scan duration in seconds.

        Returns:
            List of AccessPoint objects.
        """
        if self.aircrack_available:
            aps = self._airodump_scan(interface, timeout)
            if aps:
                return self._assess_risks(aps)

        if self.scapy_available:
            aps = self._scapy_scan(interface, timeout)
            if aps:
                return self._assess_risks(aps)

        # iwlist fallback (passive, less detailed)
        return self._iwlist_scan(interface)

    def _airodump_scan(self, interface: str, timeout: int) -> list[AccessPoint]:
        """Use airodump-ng for comprehensive AP scanning."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            prefix = os.path.join(tmpdir, 'scan')
            try:
                proc = subprocess.Popen(
                    ['airodump-ng', '--output-format', 'csv', '--write', prefix, interface],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                time.sleep(min(timeout, 30))
                proc.terminate()
                proc.wait(timeout=5)
            except (subprocess.SubprocessError, FileNotFoundError) as e:
                logger.warning(f"airodump-ng failed: {e}")
                return []

            csv_file = prefix + '-01.csv'
            if not os.path.exists(csv_file):
                return []
            return self._parse_airodump_csv(csv_file)

    def _parse_airodump_csv(self, csv_path: str) -> list[AccessPoint]:
        """Parse airodump-ng CSV output into AccessPoint objects."""
        aps = []
        in_ap_section = True
        try:
            with open(csv_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        in_ap_section = False
                        continue
                    if line.startswith('BSSID') or line.startswith('Station'):
                        continue
                    if not in_ap_section:
                        continue
                    parts = [p.strip() for p in line.split(',')]
                    if len(parts) < 14:
                        continue
                    try:
                        bssid = parts[0]
                        channel = abs(int(parts[3])) if parts[3].strip().lstrip('-').isdigit() else 0
                        signal = int(parts[8]) if parts[8].strip().lstrip('-').isdigit() else -100
                        privacy = parts[5].strip()
                        cipher = parts[6].strip()
                        auth = parts[7].strip()
                        ssid = parts[13].strip() if len(parts) > 13 else '<hidden>'

                        # Determine encryption label
                        if 'WPA3' in privacy:
                            enc = 'WPA3'
                        elif 'WPA2' in privacy:
                            enc = 'WPA2-Enterprise' if 'MGT' in auth else 'WPA2-PSK'
                        elif 'WPA' in privacy:
                            enc = 'WPA'
                        elif 'WEP' in privacy:
                            enc = 'WEP'
                        else:
                            enc = 'Open'

                        aps.append(AccessPoint(
                            ssid=ssid, bssid=bssid, channel=channel,
                            signal=signal, encryption=enc,
                            cipher=cipher, auth=auth,
                        ))
                    except (ValueError, IndexError):
                        continue
        except IOError as e:
            logger.error(f"Failed to read airodump CSV: {e}")
        return aps

    def _scapy_scan(self, interface: str, timeout: int) -> list[AccessPoint]:
        """Use scapy to sniff beacon frames."""
        from scapy.all import sniff, Dot11Beacon, Dot11Elt, Dot11  # noqa
        aps_dict = {}

        def handle_beacon(pkt):
            if pkt.haslayer(Dot11Beacon):
                bssid = pkt[Dot11].addr2
                if bssid in aps_dict:
                    return
                ssid = pkt[Dot11Elt].info.decode('utf-8', errors='replace').strip()
                channel = 0
                signal = getattr(pkt, 'dBm_AntSignal', -100)
                # Extract capability info for encryption
                cap = pkt[Dot11Beacon].cap
                if cap & 0x0010:
                    enc = 'WEP'
                else:
                    # Check RSN/WPA IEs
                    enc = 'Open'
                    ie = pkt[Dot11Elt]
                    while ie:
                        if ie.ID == 48:
                            enc = 'WPA2-PSK'
                        elif ie.ID == 221 and ie.info[:4] == b'\x00P\xf2\x01':
                            enc = 'WPA' if enc == 'Open' else enc
                        try:
                            ie = ie.payload[Dot11Elt]
                        except Exception:
                            break
                aps_dict[bssid] = AccessPoint(
                    ssid=ssid or '<hidden>', bssid=bssid,
                    channel=channel, signal=int(signal), encryption=enc,
                )

        try:
            sniff(iface=interface, prn=handle_beacon, timeout=timeout, store=False)
        except Exception as e:
            logger.error(f"Scapy sniff error: {e}")

        return list(aps_dict.values())

    def _iwlist_scan(self, interface: str) -> list[AccessPoint]:
        """Passive scan using iwlist (does not require monitor mode)."""
        aps = []
        try:
            result = subprocess.run(
                ['iwlist', interface, 'scan'],
                capture_output=True, text=True, timeout=30
            )
            current = {}
            for line in result.stdout.splitlines():
                line = line.strip()
                if 'Cell' in line and 'Address:' in line:
                    if current:
                        aps.append(AccessPoint(**current) if current.get('bssid') else None)
                    current = {'bssid': line.split('Address:')[-1].strip(), 'ssid': '', 'channel': 0, 'signal': -100, 'encryption': 'Open'}
                elif 'ESSID:' in line:
                    current['ssid'] = line.split('ESSID:')[-1].strip().strip('"')
                elif 'Channel:' in line:
                    try:
                        current['channel'] = int(line.split('Channel:')[-1])
                    except ValueError:
                        pass
                elif 'Signal level=' in line:
                    match = re.search(r'Signal level=(-?\d+)', line)
                    if match:
                        current['signal'] = int(match.group(1))
                elif 'Encryption key:on' in line:
                    current['encryption'] = 'WEP'
                elif 'WPA2' in line:
                    current['encryption'] = 'WPA2-PSK'
                elif 'WPA' in line:
                    current['encryption'] = 'WPA'
            if current.get('bssid'):
                aps.append(AccessPoint(**current))
        except (subprocess.SubprocessError, FileNotFoundError) as e:
            logger.error(f"iwlist scan failed: {e}")
        return [a for a in aps if a is not None]

    # ── WPS Assessment ───────────────────────────────────────────────────────

    def check_wps_vulnerability(self, ap: AccessPoint) -> WPSResult:
        """
        Assess WPS vulnerability on an access point.
        Checks for Pixie Dust susceptibility based on vendor and WPS state.
        Does NOT perform active exploitation — assessment only.

        Args:
            ap: The AccessPoint to assess.

        Returns:
            WPSResult with vulnerability assessment.
        """
        # Known vulnerable vendors (Pixie Dust) based on public research
        pixie_dust_vendors = {
            'Realtek', 'Ralink', 'MediaTek', 'Broadcom RTL',
        }
        wps_locked_indicators = ['locked', 'block']

        pixie_vulnerable = False
        pin_brute_possible = False
        wps_version = '2.0'
        wps_state = 'Configured'
        locked = False

        if ap.vendor:
            for v in pixie_dust_vendors:
                if v.lower() in ap.vendor.lower():
                    pixie_vulnerable = True
                    break

        # If WPS enabled and not locked, PIN brute is theoretically possible
        if ap.wps_enabled and not locked:
            pin_brute_possible = True

        notes = []
        if pixie_vulnerable:
            notes.append("Chipset may be vulnerable to Pixie Dust attack (offline WPS PIN recovery)")
        if pin_brute_possible:
            notes.append("WPS PIN brute force possible if rate-limiting not implemented")
        if not notes:
            notes.append("WPS enabled but no specific Pixie Dust vendor signature detected")

        return WPSResult(
            bssid=ap.bssid,
            ssid=ap.ssid,
            wps_version=wps_version,
            wps_state=wps_state,
            locked=locked,
            pixie_dust_vulnerable=pixie_vulnerable,
            pin_brute_possible=pin_brute_possible,
            notes='; '.join(notes),
        )

    # ── Evil Twin Detection ──────────────────────────────────────────────────

    def detect_evil_twin(self, ap_list: list[AccessPoint]) -> list[EvilTwinResult]:
        """
        Detect potential evil twin / rogue APs by finding duplicate SSIDs
        with different BSSIDs on the same or nearby channels.

        Args:
            ap_list: List of discovered access points.

        Returns:
            List of EvilTwinResult objects for suspected rogue APs.
        """
        # Group by SSID
        ssid_groups: dict[str, list[AccessPoint]] = {}
        for ap in ap_list:
            if ap.ssid and ap.ssid != '<hidden>':
                ssid_groups.setdefault(ap.ssid, []).append(ap)

        results = []
        for ssid, aps in ssid_groups.items():
            if len(aps) < 2:
                continue

            # Sort by signal strength — strongest is likely the legitimate one
            sorted_aps = sorted(aps, key=lambda a: a.signal, reverse=True)
            legitimate = sorted_aps[0]

            for suspect in sorted_aps[1:]:
                # Different BSSID with same SSID
                confidence = 'medium'
                notes = []

                # Higher confidence if encryption differs
                if suspect.encryption != legitimate.encryption:
                    confidence = 'high'
                    notes.append(f"Encryption mismatch: legitimate={legitimate.encryption}, rogue={suspect.encryption}")

                # Higher confidence if very weak signal (may be local attacker device)
                if suspect.signal < -75:
                    notes.append("Weak signal may indicate mobile rogue device")
                elif suspect.signal > legitimate.signal - 10:
                    confidence = 'high'
                    notes.append("Similar signal strength — rogue may be nearby or using directional antenna")

                results.append(EvilTwinResult(
                    original_ssid=ssid,
                    original_bssid=legitimate.bssid,
                    rogue_bssid=suspect.bssid,
                    rogue_channel=suspect.channel,
                    confidence=confidence,
                    notes='; '.join(notes) if notes else 'Duplicate SSID detected',
                ))

        return results

    # ── Handshake & PMKID ────────────────────────────────────────────────────

    def capture_handshake_guidance(self, interface: str, bssid: str, ssid: str) -> dict:
        """
        Provide guidance for capturing WPA2 4-way handshake.
        Returns the command parameters rather than executing them,
        to allow the user to review before running.

        Args:
            interface: Monitor mode interface.
            bssid: Target AP BSSID.
            ssid: Target SSID for output file naming.

        Returns:
            Dict with 'capture_command', 'deauth_command', 'notes'.
        """
        safe_ssid = re.sub(r'[^\w-]', '_', ssid)
        return {
            'capture_command': f'airodump-ng --bssid {bssid} -w {safe_ssid}_capture {interface}',
            'deauth_command': f'aireplay-ng --deauth 5 -a {bssid} {interface}',
            'crack_command': f'aircrack-ng -w /path/to/wordlist.txt {safe_ssid}_capture-01.cap',
            'notes': (
                'AUTHORIZED USE ONLY. '
                '1) Start capture with the capture_command first. '
                '2) Optionally send deauth frames to force reconnection. '
                '3) Once handshake captured, crack offline with aircrack-ng or hashcat. '
                'hashcat mode for WPA2: -m 22000'
            ),
        }

    def check_pmkid(self, interface: str, bssid: str) -> dict:
        """
        Provide PMKID capture guidance (modern WPA2 cracking method,
        does not require client deauthentication).

        Returns:
            Dict with command guidance and notes.
        """
        return {
            'hcxdumptool_command': f'hcxdumptool -i {interface} --filterlist_ap={bssid} -w pmkid.pcapng',
            'hcxtools_command': 'hcxpcapngtool -o pmkid.hc22000 pmkid.pcapng',
            'hashcat_command': 'hashcat -m 22000 pmkid.hc22000 /path/to/wordlist.txt',
            'notes': (
                'PMKID attack does not require any associated client. '
                'Requires hcxdumptool and hcxtools. '
                'AUTHORIZED USE ONLY.'
            ),
        }

    # ── Risk Assessment ───────────────────────────────────────────────────────

    def _assess_risks(self, aps: list[AccessPoint]) -> list[AccessPoint]:
        """Add risk levels and vulnerability notes to each AP."""
        for ap in aps:
            vulns = []
            if ap.encryption == 'WEP':
                ap.risk = 'critical'
                ap.status = 'critical'
                vulns.append('WEP — cryptographically broken, crackable in minutes')
            elif ap.encryption == 'Open':
                ap.risk = 'critical'
                ap.status = 'critical'
                vulns.append('Open network — no encryption')
            elif ap.wps_enabled:
                ap.risk = 'high'
                ap.status = 'vulnerable'
                vulns.append('WPS enabled — potential Pixie Dust / PIN brute force')
            elif ap.encryption in ('WPA', 'WPA2-PSK'):
                ap.risk = 'medium'
                ap.status = 'weak'
                vulns.append('PSK mode — vulnerable to offline dictionary attacks on captured handshake')
            else:
                ap.risk = 'low'
                ap.status = 'secure'
            ap.vulnerabilities = vulns
        return aps

    # ── Utility ──────────────────────────────────────────────────────────────

    def _check_scapy(self) -> bool:
        try:
            import scapy.all  # noqa
            return True
        except ImportError:
            logger.info("Scapy not available")
            return False

    def _check_aircrack(self) -> bool:
        try:
            result = subprocess.run(['airmon-ng', '--help'], capture_output=True, timeout=3)
            return result.returncode in (0, 1)
        except (subprocess.SubprocessError, FileNotFoundError):
            return False
