"""
discovery.py - network discovery for RogueTell.

Everything here uses only the Python standard library. No nmap, no Npcap,
no GPL-encumbered dependencies.

Methods, ordered by how much they reveal:
  1. ONVIF WS-Discovery  - conforming cameras answer for themselves
  2. ARP table           - MAC address for everything on the L2 segment
  3. mDNS / SSDP         - devices that advertise services
  4. TCP connect scan    - open ports
  5. Banner grabbing     - what is actually listening on the port

Copyright (C) 2026 Blodrobbsen. Licensed under AGPL-3.0.
See LICENSE for details.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import platform
import re
import socket
import struct
import subprocess
import time
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
IEEE_URL = "https://standards-oui.ieee.org/oui/oui.csv"
OUI_CACHE = HERE / "oui-cache.json"
IS_WINDOWS = platform.system() == "Windows"


# --------------------------------------------------------------------------
# Setup and helpers
# --------------------------------------------------------------------------

def load_config() -> dict:
    with open(HERE / "vendors.json", encoding="utf-8") as f:
        return json.load(f)


def _run(command: list[str], timeout: int = 20) -> str:
    """Run a system command and return stdout. Empty string on failure."""
    try:
        res = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            # Windows consoles often use cp850; errors=replace prevents crashes
            encoding="utf-8",
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0,
        )
        return res.stdout or ""
    except (subprocess.SubprocessError, OSError, FileNotFoundError):
        return ""


def local_ip() -> str:
    """Find the IP of the interface used to reach the outside world."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # No packets are sent - the kernel just picks a route
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def find_subnet(ip: str | None = None, prefix: int = 24) -> ipaddress.IPv4Network:
    ip = ip or local_ip()
    return ipaddress.ip_network(f"{ip}/{prefix}", strict=False)


def normalize_mac(mac: str) -> str:
    clean = re.sub(r"[^0-9a-fA-F]", "", mac).upper()
    if len(clean) != 12:
        return ""
    return ":".join(clean[i:i + 2] for i in range(0, 12, 2))


# --------------------------------------------------------------------------
# Vendor lookup (OUI)
# --------------------------------------------------------------------------

def fetch_oui_database(force: bool = False, quiet: bool = False) -> dict[str, str]:
    """
    Download the IEEE OUI database and cache it locally.
    IEEE data is free to use. Falls back to the seed list when offline.
    """
    config = load_config()

    if OUI_CACHE.exists() and not force:
        age_days = (time.time() - OUI_CACHE.stat().st_mtime) / 86400
        if age_days < 90:
            try:
                with open(OUI_CACHE, encoding="utf-8") as f:
                    return json.load(f)
            except (json.JSONDecodeError, OSError):
                pass

    if not quiet:
        print("  Fetching vendor database from IEEE ...", end=" ", flush=True)

    try:
        req = urllib.request.Request(IEEE_URL, headers={"User-Agent": "RogueTell/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except Exception:
        if not quiet:
            print("failed - using offline list")
        return dict(config["fallback_prefixes"])

    database: dict[str, str] = {}
    for line in raw.splitlines()[1:]:
        # Format: Registry,Assignment,Organization Name,Organization Address
        parts = line.split(",", 3)
        if len(parts) < 3:
            continue
        prefix = re.sub(r"[^0-9A-Fa-f]", "", parts[1]).upper()
        if len(prefix) != 6:
            continue
        name = parts[2].strip().strip('"')
        database[":".join(prefix[i:i + 2] for i in range(0, 6, 2))] = name

    if database:
        try:
            with open(OUI_CACHE, "w", encoding="utf-8") as f:
                json.dump(database, f)
        except OSError:
            pass
        if not quiet:
            print(f"{len(database)} vendors")
        return database

    if not quiet:
        print("empty response - using offline list")
    return dict(config["fallback_prefixes"])


def lookup_vendor(mac: str, database: dict[str, str]) -> str:
    if not mac:
        return ""
    return database.get(mac[:8], "")


def is_locally_administered(mac: str) -> bool:
    """
    Second bit of the first octet set = randomized/local MAC.
    Phones do this. Cameras essentially never do, so it is a useful
    signal for filtering out noise.
    """
    if not mac:
        return False
    try:
        return bool(int(mac[:2], 16) & 0b10)
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Step 1: ARP - who exists on the segment
# --------------------------------------------------------------------------

def wake_arp(net: ipaddress.IPv4Network, threads: int = 128) -> None:
    """
    Send an empty UDP datagram to every address to force ARP resolution.
    No reply is expected - the point is that the kernel must resolve the
    MAC in order to send, and the result lands in the ARP table.

    This finds devices that ignore both ping and every TCP port.
    """
    def poke(ip: str) -> None:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.1)
            s.sendto(b"\x00", (ip, 9))  # port 9 = discard
            s.close()
        except OSError:
            pass

    hosts = [str(ip) for ip in net.hosts()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        list(pool.map(poke, hosts))
    time.sleep(1.5)  # let the ARP replies arrive


def read_arp_table() -> dict[str, str]:
    """Read the system ARP cache. Returns {ip: mac}."""
    out = _run(["arp", "-a"])
    found: dict[str, str] = {}

    for line in out.splitlines():
        ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
        mac_m = re.search(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", line)
        if not (ip_m and mac_m):
            continue
        mac = normalize_mac(mac_m.group(0))
        if not mac or mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
            continue
        if mac.startswith(("01:00:5E", "33:33")):  # multicast
            continue
        found[ip_m.group(1)] = mac

    return found


def ping(ip: str, timeout_ms: int = 700) -> bool:
    """ICMP via the system ping - works without administrator rights."""
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    out = _run(cmd, timeout=timeout_ms // 1000 + 3)
    if not out:
        return False
    low = out.lower()
    if "unreachable" in low or "100% packet loss" in low:
        return False
    return bool(re.search(r"ttl[=:]", low))


def ping_sweep(net: ipaddress.IPv4Network, threads: int = 96) -> set[str]:
    hosts = [str(ip) for ip in net.hosts()]
    alive: set[str] = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(ping, ip): ip for ip in hosts}
        for f in concurrent.futures.as_completed(futures):
            try:
                if f.result():
                    alive.add(futures[f])
            except Exception:
                pass
    return alive


# --------------------------------------------------------------------------
# Step 2: TCP connect scan
# --------------------------------------------------------------------------

def port_open(ip: str, port: int, timeout: float = 0.6) -> bool:
    """
    TCP connect scan. connect_ex returns 0 for an open port, an error code
    on RST (host exists, port closed) or on timeout.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except OSError:
        return False


def scan_ports(
    hosts: list[str],
    ports: list[int],
    timeout: float = 0.6,
    threads: int = 200,
) -> dict[str, list[int]]:
    jobs = [(ip, p) for ip in hosts for p in ports]
    result: dict[str, list[int]] = {ip: [] for ip in hosts}

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {
            pool.submit(port_open, ip, p, timeout): (ip, p) for ip, p in jobs
        }
        for f in concurrent.futures.as_completed(futures):
            ip, p = futures[f]
            try:
                if f.result():
                    result[ip].append(p)
            except Exception:
                pass

    for ip in result:
        result[ip].sort()
    return result


# --------------------------------------------------------------------------
# Step 3: Banner grabbing - what is really listening there?
# --------------------------------------------------------------------------

def rtsp_banner(ip: str, port: int, timeout: float = 2.5) -> str:
    """
    Send OPTIONS to the RTSP port. Cameras reply with RTSP/1.0 and often
    a Server header that reveals make and model.
    """
    request = (
        f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\n"
        "CSeq: 1\r\n"
        "User-Agent: RogueTell\r\n\r\n"
    ).encode()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) != 0:
                return ""
            s.sendall(request)
            return s.recv(2048).decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def http_banner(ip: str, port: int, timeout: float = 2.5) -> str:
    """
    Fetch HTTP headers and <title>. The WWW-Authenticate realm is often the
    most revealing - cheap cameras put the model name straight into it.
    """
    request = (
        f"GET / HTTP/1.1\r\nHost: {ip}\r\n"
        "User-Agent: Mozilla/5.0 (RogueTell)\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) != 0:
                return ""
            s.sendall(request)
            chunks = b""
            while len(chunks) < 8192:
                part = s.recv(4096)
                if not part:
                    break
                chunks += part
    except OSError:
        return ""

    text = chunks.decode("utf-8", errors="replace")
    lines: list[str] = []

    for line in text.split("\r\n\r\n")[0].splitlines():
        if re.match(r"^(HTTP/|Server:|WWW-Authenticate:|X-|Set-Cookie:)", line, re.I):
            lines.append(line.strip())

    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if title:
        lines.append(f"Title: {title.group(1).strip()[:120]}")

    return "\n".join(lines[:8])


# --------------------------------------------------------------------------
# Step 4: ONVIF WS-Discovery - the single strongest method
# --------------------------------------------------------------------------

ONVIF_PROBE = """<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
 xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<e:Header>
<w:MessageID>uuid:{mid}</w:MessageID>
<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
</e:Header>
<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body>
</e:Envelope>"""


def onvif_discovery(wait: float = 4.0) -> dict[str, dict]:
    """
    Send a WS-Discovery Probe to 239.255.255.250:3702.
    ONVIF is the IP camera standard - a reply here is close to proof.
    Returns {ip: {"url": ..., "scopes": [...]}}
    """
    found: dict[str, dict] = {}
    packet = ONVIF_PROBE.format(mid=uuid.uuid4()).encode()

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.settimeout(0.6)
        s.bind(("", 0))
    except OSError:
        return found

    try:
        for _ in range(3):  # UDP is unreliable - send several times
            try:
                s.sendto(packet, ("239.255.255.250", 3702))
            except OSError:
                pass
            time.sleep(0.25)

        end = time.time() + wait
        while time.time() < end:
            try:
                data, sender = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            reply = data.decode("utf-8", errors="replace")
            if "ProbeMatch" not in reply and "NetworkVideoTransmitter" not in reply:
                continue

            ip = sender[0]
            xaddr = re.search(r"<[^>]*XAddrs[^>]*>(.*?)<", reply, re.S)
            scopes = re.search(r"<[^>]*Scopes[^>]*>(.*?)<", reply, re.S)

            entry = {"url": xaddr.group(1).strip() if xaddr else "", "scopes": []}
            if scopes:
                for sc in scopes.group(1).split():
                    if "onvif://www.onvif.org/" in sc:
                        entry["scopes"].append(
                            sc.replace("onvif://www.onvif.org/", "")
                        )
            found[ip] = entry
    finally:
        s.close()

    return found


# --------------------------------------------------------------------------
# Step 5: SSDP / UPnP
# --------------------------------------------------------------------------

def ssdp_discovery(wait: float = 4.0) -> dict[str, list[str]]:
    """M-SEARCH against 239.255.255.250:1900. Catches UPnP devices."""
    found: dict[str, list[str]] = {}
    msearch = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode()

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.settimeout(0.6)
    except OSError:
        return found

    try:
        for _ in range(2):
            try:
                s.sendto(msearch, ("239.255.255.250", 1900))
            except OSError:
                pass
            time.sleep(0.2)

        end = time.time() + wait
        while time.time() < end:
            try:
                data, sender = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            reply = data.decode("utf-8", errors="replace")
            ip = sender[0]
            details: list[str] = []
            for field in ("SERVER", "ST", "USN", "LOCATION"):
                m = re.search(rf"^{field}\s*:\s*(.+)$", reply, re.I | re.M)
                if m:
                    details.append(f"{field}: {m.group(1).strip()[:120]}")
            if details:
                existing = found.setdefault(ip, [])
                for d in details:
                    if d not in existing:
                        existing.append(d)
    finally:
        s.close()

    return found


# --------------------------------------------------------------------------
# Step 6: mDNS / Bonjour
# --------------------------------------------------------------------------

MDNS_SERVICES = [
    "_rtsp._tcp.local",
    "_onvif._tcp.local",
    "_axis-video._tcp.local",
    "_http._tcp.local",
    "_https._tcp.local",
    "_googlecast._tcp.local",
    "_homekit._tcp.local",
    "_hap._tcp.local",
    "_dahua._tcp.local",
    "_workstation._tcp.local",
    "_services._dns-sd._udp.local",
]


def _encode_dns_name(name: str) -> bytes:
    out = b""
    for part in name.split("."):
        if part:
            out += bytes([len(part)]) + part.encode()
    return out + b"\x00"


def _decode_dns_name(data: bytes, pos: int, depth: int = 0) -> tuple[str, int]:
    """Decode a DNS name, following compression pointers."""
    parts: list[str] = []
    jumped = False
    end_pos = pos

    while depth < 20:
        if pos >= len(data):
            break
        length = data[pos]

        if length == 0:
            pos += 1
            if not jumped:
                end_pos = pos
            break

        if length & 0xC0 == 0xC0:  # compression pointer
            if pos + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            if pointer >= len(data) or pointer == pos:
                break
            pos = pointer
            depth += 1
            continue

        pos += 1
        parts.append(data[pos:pos + length].decode("utf-8", errors="replace"))
        pos += length
        if not jumped:
            end_pos = pos

    return ".".join(parts), end_pos


def mdns_discovery(wait: float = 4.0) -> dict[str, list[str]]:
    """
    Send PTR queries to 224.0.0.251:5353 and collect names from the replies.
    Returns {ip: [service_name, ...]}.
    """
    found: dict[str, list[str]] = {}

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.settimeout(0.6)
    except OSError:
        return found

    try:
        for service in MDNS_SERVICES:
            header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
            question = _encode_dns_name(service) + struct.pack(">HH", 12, 1)
            try:
                s.sendto(header + question, ("224.0.0.251", 5353))
            except OSError:
                pass
            time.sleep(0.05)

        end = time.time() + wait
        while time.time() < end:
            try:
                data, sender = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            ip = sender[0]
            names = _parse_mdns_reply(data)
            if names:
                existing = found.setdefault(ip, [])
                for n in names:
                    if n not in existing:
                        existing.append(n)
    finally:
        s.close()

    return found


def _parse_mdns_reply(data: bytes) -> list[str]:
    """Lightweight parser: pulls names out of the question and answer sections."""
    names: list[str] = []
    try:
        if len(data) < 12:
            return names
        _, _, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
        pos = 12

        for _ in range(min(qd, 40)):
            n, pos = _decode_dns_name(data, pos)
            pos += 4
            if n:
                names.append(n)

        for _ in range(min(an + ns + ar, 80)):
            if pos >= len(data):
                break
            n, pos = _decode_dns_name(data, pos)
            if pos + 10 > len(data):
                break
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            rdata_start = pos
            pos += rdlen
            if n:
                names.append(n)
            # PTR (12) and SRV (33) contain further names
            if rtype == 12 and rdlen:
                m, _ = _decode_dns_name(data, rdata_start)
                if m:
                    names.append(m)
            elif rtype == 33 and rdlen > 6:
                m, _ = _decode_dns_name(data, rdata_start + 6)
                if m:
                    names.append(m)
    except (struct.error, IndexError):
        pass

    return [n for n in dict.fromkeys(names) if _valid_dns_name(n)]


_DNS_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._\- ]{0,126}$")


def _valid_dns_name(name: str) -> bool:
    """
    Filter out garbage from malformed packets. A misparsed packet can yield
    random bytes that look like a name - those must not reach the report.
    """
    if not name or len(name) > 127 or name.endswith(".arpa"):
        return False
    if not name.isprintable():
        return False
    return bool(_DNS_NAME.match(name))


# --------------------------------------------------------------------------
# Step 7: Nearby wireless networks (Windows / Linux with nmcli)
# --------------------------------------------------------------------------

def nearby_networks() -> list[dict]:
    """
    List nearby access points. This is NOT monitor mode - we see only the
    APs, not their clients. But an AP with a camera OUI in its BSSID, or a
    hidden SSID, is worth noting.
    """
    networks: list[dict] = []

    if IS_WINDOWS:
        out = _run(["netsh", "wlan", "show", "networks", "mode=bssid"])
        current: dict | None = None
        for line in out.splitlines():
            line = line.strip()
            m = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line)
            if m:
                if current:
                    networks.append(current)
                ssid = m.group(1).strip()
                current = {
                    "ssid": ssid or "(hidden)",
                    "bssid": [],
                    "signal": "",
                    "channel": "",
                }
                continue
            if current is None:
                continue
            m = re.match(r"^BSSID\s+\d+\s*:\s*(.+)$", line)
            if m:
                current["bssid"].append(normalize_mac(m.group(1)))
            m = re.match(r"^(?:Signal|Signalstyrke)\s*:\s*(.+)$", line, re.I)
            if m and not current["signal"]:
                current["signal"] = m.group(1).strip()
            m = re.match(r"^(?:Channel|Kanal)\s*:\s*(.+)$", line, re.I)
            if m and not current["channel"]:
                current["channel"] = m.group(1).strip()
        if current:
            networks.append(current)
    else:
        out = _run(["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,CHAN", "device", "wifi", "list"])
        for line in out.splitlines():
            # nmcli escapes colons inside BSSID with a backslash
            fields = re.split(r"(?<!\\):", line)
            if len(fields) < 4:
                continue
            ssid = fields[0].strip() or "(hidden)"
            bssid = normalize_mac(fields[1].replace("\\", ""))
            networks.append({
                "ssid": ssid,
                "bssid": [bssid] if bssid else [],
                "signal": fields[2].strip(),
                "channel": fields[3].strip(),
            })

    return networks
