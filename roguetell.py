#!/usr/bin/env python3
"""
RogueTell - find network-connected cameras in the room you are in.

A "rogue" is an unauthorized device on a network. A "tell" is the
involuntary signal that gives away someone who is hiding something.
This tool looks for rogue devices that tell on themselves.

Usage:
    python roguetell.py                      # scan your own subnet
    python roguetell.py --net 192.168.1.0/24
    python roguetell.py --fast               # skip the ping sweep
    python roguetell.py --thorough           # more ports, longer timeout
    python roguetell.py --no-browser         # do not open the report

Only scan networks you own or are a guest on.

Copyright (C) 2026 Blodrobbsen. Licensed under AGPL-3.0.
See LICENSE for details.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import platform
import re
import sys
import time
import webbrowser
from datetime import datetime
from pathlib import Path

import discovery as disc
import report

HERE = Path(__file__).resolve().parent

# Windows consoles often use cp850 and choke on non-ASCII output.
# errors="replace" ensures printing can never abort a scan.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError, ValueError):
        pass

# 8008 (Google Cast) and 49152 (UPnP) are not camera ports, but they help
# identify WHAT a device is - knowing something is a Chromecast is useful
# in itself, and saves the user from running --thorough to find out.
STANDARD_PORTS = [80, 81, 88, 443, 554, 5000, 8000, 8008, 8080, 8081,
                  8554, 8899, 9000, 34567, 37777, 49152]
THOROUGH_PORTS = STANDARD_PORTS + [23, 1935, 2020, 5001, 7001, 8001,
                                   8888, 9001, 9999, 10554, 37778, 50000]

CAMERA_WORDS = re.compile(
    r"hikvision|dahua|vivotek|mobotix|reolink|amcrest|foscam|uniview|"
    r"tiandy|imou|lorex|swann|annke|vstarcam|sricam|arlo|wyze|eufy|goke|"
    r"ipcam|ip.?camera|netcam|webcam|xmeye|v380|"
    r"surveillance|doorbell|hi3516|hi3518|anjvision|"
    # DIY platforms - common in homemade hidden cameras
    r"esp32.?cam|esp.?cam|ov2640|ov5640|raspberry.?pi.?cam|picam|"
    # software-based camera servers
    r"motioneye|mjpg.?streamer|zoneminder|shinobi|frigate|blue.?iris|"
    r"agentdvr|tinycam|"
    # short words that NEED word boundaries or they match ordinary names
    r"(?<![a-z])(?:onvif|rtsp|nvr|dvr|axis)(?![a-z])|"
    # 'cam' should hit ipcam/webcam but not Cambridge - right boundary only
    r"cam(?![a-z])",
    re.I,
)

# Patterns for device and service names. Device names are compound
# ("IPCAM-4A2B"), so the rules differ per pattern:
#   - long/distinctive words: free substring
#   - short words: full word boundary, otherwise 'nest' matches "Ernest"
#     and 'ring' matches "File-Sharing"
NAME_PATTERN = re.compile(
    r"hikvision|dahua|reolink|surveillance|doorbell|vstarcam|foscam|"
    r"amcrest|tapo|v380|goke|"
    r"(?<![a-z])(?:ipc|nvr|dvr|onvif|rtsp|axis|wyze|eufy|arlo|nest|ring|yi)(?![a-z])|"
    r"cam(?![a-z])",
    re.I,
)

# Chip platforms often used for homemade cameras. Not proof in themselves -
# an ESP32 can be anything - but worth flagging weakly.
DIY_PLATFORMS = ("espressif", "raspberry pi")


def _word_match(keyword: str, text: str) -> bool:
    """
    Match a keyword as a whole word.

    Plain substring matching produced false hits: 'acti' matched ActionTec,
    'ring' matched Engineering, 'nest' matched Ernest. Word boundaries
    remove that entire class of error. Multi-word phrases ('axis
    communications') match as a unit, with boundaries at each end.
    """
    return re.search(
        r"(?<![a-z0-9])" + re.escape(keyword) + r"(?![a-z0-9])",
        text, re.I,
    ) is not None


def _any_word_match(keywords: list[str], text: str) -> str:
    """Return the first keyword that matches, or an empty string."""
    for k in keywords:
        if _word_match(k, text):
            return k
    return ""


# --------------------------------------------------------------------------
# Network context
# --------------------------------------------------------------------------

def find_gateway() -> str:
    if platform.system() == "Windows":
        out = disc._run(["route", "print", "-4", "0.0.0.0"])
        for line in out.splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[0] == "0.0.0.0":
                if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", fields[2]):
                    return fields[2]
    else:
        out = disc._run(["ip", "route", "show", "default"])
        m = re.search(r"via\s+(\d{1,3}(?:\.\d{1,3}){3})", out)
        if m:
            return m.group(1)
    return ""


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------

def score(device: dict, config: dict) -> dict:
    points = 0
    reasons: list[str] = []

    vendor = (device.get("vendor") or "").lower()
    name = " ".join(device.get("services", []) + [device.get("name") or ""]).lower()
    ports = device.get("open_ports", [])
    banners = " ".join(str(b) for b in device.get("banners", {}).values()).lower()

    # An ONVIF reply is close to proof
    if device.get("onvif"):
        points += 55
        reasons.append("Answered an ONVIF camera probe (WS-Discovery)")

    # RTSP. Port keys should be numeric strings, but an unexpected key must
    # not derail the whole scan - hence tolerant parsing.
    def _port_num(p) -> int:
        try:
            return int(p)
        except (TypeError, ValueError):
            return -1

    rtsp_reply = any(
        "rtsp/1.0" in str(b).lower()
        for p, b in device.get("banners", {}).items()
        if _port_num(p) in (554, 8554, 10554)
    )
    if rtsp_reply:
        points += 40
        reasons.append("Responds with RTSP \u2013 offers a live video stream")
    elif any(p in ports for p in (554, 8554, 10554)):
        points += 22
        reasons.append("RTSP port open (554/8554)")

    # DVR-specific ports
    dvr = [p for p in ports if p in (34567, 37777, 37778, 8899)]
    if dvr:
        points += 30
        reasons.append(f"DVR/NVR protocol port open ({', '.join(map(str, dvr))})")

    # Vendor. Word-boundary matching: see _word_match for why.
    if vendor:
        if _any_word_match(config["camera_vendors"], vendor):
            points += 32
            reasons.append(f"MAC belongs to a camera manufacturer ({device['vendor']})")
        elif _any_word_match(list(DIY_PLATFORMS), vendor):
            points += 18
            reasons.append(
                f"Chip platform commonly used in homemade cameras "
                f"({device['vendor']})")
        elif _any_word_match(config["iot_vendors"], vendor):
            points += 8
            reasons.append(f"MAC belongs to an IoT manufacturer ({device['vendor']})")

    # Names and advertised services
    if name.strip():
        if NAME_PATTERN.search(name):
            points += 25
            reasons.append("Device name or service points to a camera")
        if "_rtsp._tcp" in name or "_onvif._tcp" in name or "_axis-video" in name:
            points += 38
            reasons.append("Advertises a video service over mDNS")

    # Banner content
    if banners and CAMERA_WORDS.search(banners):
        points += 25
        reasons.append("Banner text contains camera-specific markers")

    # Authentication dialog naming a camera
    if "www-authenticate" in banners and CAMERA_WORDS.search(banners):
        points += 10
        reasons.append("Login dialog identifies itself as a camera")

    # No open ports and no advertising: the device is not listening to
    # anything. A camera streaming video MUST have something open, or it has
    # no channel to deliver the picture through. A bare MAC hit is then
    # weak evidence.
    silent = (not ports and not device.get("onvif")
              and not device.get("services") and not device.get("banners"))
    if silent and points > 0:
        points = max(0, points - 20)
        device["note"] = ("No open ports and no advertising \u2013 "
                          "this device is not delivering a video stream now")

    # Randomized MAC = almost always a phone or computer
    if disc.is_locally_administered(device.get("mac", "")):
        device["note"] = "Randomized MAC \u2013 most likely a phone or computer"
        points = max(0, points - 10)

    if points >= 55:
        level = "strong"
    elif points >= 30:
        level = "moderate"
    elif points >= 12:
        level = "weak"
    else:
        level = "none"

    device["points"] = points
    device["reasons"] = reasons
    device["level"] = level
    return device


# --------------------------------------------------------------------------
# Main logic
# --------------------------------------------------------------------------

def run_scan(args) -> dict:
    start = time.time()
    config = disc.load_config()

    my_ip = disc.local_ip()
    gateway = find_gateway()
    net = (ipaddress.ip_network(args.net, strict=False)
           if args.net else disc.find_subnet(my_ip))

    # Safety limit. A /16 is 65,534 addresses and takes hours; a /8 takes
    # over a week. Without this guard, --net 10.0.0.0/8 would look like the
    # machine had hung. /22 = 1022 addresses is plenty for a home network.
    if net.num_addresses > 4096:
        print(f"\n  The network {net} has {net.num_addresses:,} addresses.")
        print("  That is too large to scan sensibly (it would take hours).")
        print("  Specify a smaller range, for example:")
        print(f"    --net {my_ip.rsplit('.', 1)[0]}.0/24")
        raise SystemExit(2)

    print()
    print("  RogueTell")
    print("  " + "-" * 52)
    print(f"  Network   : {net}")
    print(f"  My IP     : {my_ip}")
    print(f"  Gateway   : {gateway or 'unknown'}")
    print()

    oui = disc.fetch_oui_database(quiet=False)

    # --- Multicast discovery (run in parallel, all listening at once)
    print("  Listening for devices that advertise ...", end=" ", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        f_onvif = pool.submit(disc.onvif_discovery, 4.0)
        f_ssdp = pool.submit(disc.ssdp_discovery, 4.0)
        f_mdns = pool.submit(disc.mdns_discovery, 4.0)
        onvif = f_onvif.result()
        ssdp = f_ssdp.result()
        mdns = f_mdns.result()
    print(f"ONVIF: {len(onvif)}, SSDP: {len(ssdp)}, mDNS: {len(mdns)}")

    # --- ARP
    print("  Mapping devices on the segment (ARP) ...", end=" ", flush=True)
    disc.wake_arp(net)
    arp = disc.read_arp_table()
    arp = {ip: mac for ip, mac in arp.items()
           if ipaddress.ip_address(ip) in net}
    print(f"{len(arp)} MAC addresses")

    # --- Ping
    alive: set[str] = set(arp)
    ping_replies: set[str] = set()
    if not args.fast:
        print("  Ping sweep ...", end=" ", flush=True)
        ping_replies = disc.ping_sweep(net)
        alive |= ping_replies
        print(f"{len(alive)} hosts total")

    alive |= set(onvif) | set(ssdp) | set(mdns)
    alive = {ip for ip in alive if ipaddress.ip_address(ip) in net}

    # Our own machine is normally excluded. But if it advertised itself as a
    # camera (typically because testcamera.py is running here), don't hide it.
    self_advertised = my_ip in onvif or my_ip in mdns or my_ip in ssdp
    if not args.include_self:
        alive.discard(my_ip)
        if self_advertised:
            print("  Note: your own machine answered as a camera. "
                  "Use --include-self to include it.")

    # --- Port scan
    ports = THOROUGH_PORTS if args.thorough else STANDARD_PORTS
    timeout = 1.2 if args.thorough else 0.6
    hosts = sorted(alive, key=lambda x: tuple(map(int, x.split("."))))

    if not hosts:
        print("  No other devices found on the network.")
    print(f"  Scanning {len(ports)} ports on {len(hosts)} hosts ...",
          end=" ", flush=True)
    port_results = disc.scan_ports(hosts, ports, timeout=timeout)
    open_count = sum(len(v) for v in port_results.values())
    print(f"{open_count} open ports")

    # --- Banner grabbing
    print("  Grabbing banners ...", end=" ", flush=True)
    banners = grab_all_banners(port_results)
    print(f"{sum(len(b) for b in banners.values())} replies")

    # --- Assemble
    devices = []
    for ip in hosts:
        mac = arp.get(ip, "")
        services = list(mdns.get(ip, [])) + list(ssdp.get(ip, []))
        device = {
            "ip": ip,
            "mac": mac,
            "vendor": disc.lookup_vendor(mac, oui),
            "name": guess_name(services),
            "open_ports": port_results.get(ip, []),
            "banners": banners.get(ip, {}),
            "onvif": ip in onvif,
            "onvif_url": onvif.get(ip, {}).get("url", ""),
            "onvif_scopes": onvif.get(ip, {}).get("scopes", []),
            "services": services,
            "is_gateway": ip == gateway,
            "note": "",
        }
        devices.append(score(device, config))

    devices.sort(key=lambda d: (-d["points"], tuple(map(int, d["ip"].split(".")))))

    # --- Nearby APs
    print("  Checking nearby wireless networks ...", end=" ", flush=True)
    aps = disc.nearby_networks()
    for a in aps:
        a["vendor"] = next(
            (disc.lookup_vendor(b, oui) for b in a["bssid"]
             if disc.lookup_vendor(b, oui)), ""
        )
    print(f"{len(aps)} networks")

    # --- Client isolation?
    real = [d for d in devices if not d["is_gateway"]]
    isolated = len(real) == 0 and bool(gateway)

    # --- Is our own firewall in the way?
    # ARP and multicast replies arrive regardless of the firewall (they are
    # direct responses to something we sent). ICMP echo, by contrast, is
    # often blocked by Windows Defender. If we see devices via ARP but got
    # no ping replies, it is our own firewall - not the network - that is
    # dampening the result.
    firewall_suspected = ""
    if not args.fast and platform.system() == "Windows":
        if len(arp) >= 2 and len(ping_replies) == 0:
            firewall_suspected = (
                "Devices were found via ARP, but none answered a ping. "
                "The Windows firewall on this machine is probably blocking "
                "the replies. Run firewall_setup.py once, or start the scan "
                "as administrator, for full coverage.")

    warning = ""
    if isolated:
        warning = ("Only the router is visible. The network probably uses "
                   "client isolation, which is common on guest and hotel "
                   "networks. No network scanner can see other devices then "
                   "\u2013 a camera could exist without being visible here.")
    elif firewall_suspected:
        warning = firewall_suspected
    elif not disc.OUI_CACHE.exists():
        warning = ("The vendor database could not be downloaded. "
                   "Vendor identification is limited to the offline list.")

    return {
        "timestamp": datetime.now(),
        "duration": time.time() - start,
        "network": str(net),
        "my_ip": my_ip,
        "gateway": gateway,
        "devices": devices,
        "access_points": aps,
        "warning": warning,
        "isolated": isolated,
        "firewall_suspected": bool(firewall_suspected),
        "port_count": len(ports),
        "thorough": args.thorough,
        "oui_ok": disc.OUI_CACHE.exists(),
    }


def grab_all_banners(port_results: dict[str, list[int]]) -> dict[str, dict[str, str]]:
    jobs = []
    for ip, ports in port_results.items():
        for p in ports:
            jobs.append((ip, p))

    result: dict[str, dict[str, str]] = {}

    def grab(ip: str, port: int) -> tuple[str, int, str]:
        if port in (554, 8554, 10554):
            return ip, port, disc.rtsp_banner(ip, port)
        return ip, port, disc.http_banner(ip, port)

    if not jobs:
        return result

    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as pool:
        futures = [pool.submit(grab, ip, p) for ip, p in jobs]
        for f in concurrent.futures.as_completed(futures):
            try:
                ip, port, banner = f.result()
            except Exception:
                continue
            if banner:
                result.setdefault(ip, {})[str(port)] = banner

    return result


def guess_name(services: list[str]) -> str:
    for s in services:
        if s.startswith(("SERVER:", "ST:", "USN:", "LOCATION:")):
            continue
        if s.endswith(".local") and not s.startswith("_"):
            return s.replace(".local", "")
    for s in services:
        if s.startswith("SERVER:"):
            return s[7:].strip()[:60]
    return ""


def print_summary(data: dict) -> None:
    devices = data["devices"]
    hits = [d for d in devices if d["level"] in ("strong", "moderate")]

    print()
    print("  " + "=" * 52)
    if hits:
        word = "device" if len(hits) == 1 else "devices"
        print(f"  {len(hits)} {word} with camera characteristics:")
        print()
        for d in hits:
            mark = "!!" if d["level"] == "strong" else " !"
            print(f"  {mark} {d['ip']:<16} {(d['vendor'] or 'unknown vendor')[:36]}")
            for r in d["reasons"][:3]:
                print(f"       - {r}")
    else:
        print("  No devices with clear camera characteristics.")
    print("  " + "=" * 52)
    word = "device" if len(devices) == 1 else "devices"
    print(f"  {len(devices)} {word} total. {data['duration']:.0f} seconds.")
    print()


def main() -> int:
    p = argparse.ArgumentParser(
        description="Find network-connected cameras on the local network.")
    p.add_argument("--net", help="Subnet to scan, e.g. 192.168.1.0/24")
    p.add_argument("--fast", action="store_true", help="Skip the ping sweep")
    p.add_argument("--thorough", action="store_true",
                   help="More ports and longer timeout")
    p.add_argument("--out", default=None, help="Filename for the HTML report")
    p.add_argument("--no-browser", action="store_true",
                   help="Do not open the report automatically")
    p.add_argument("--include-self", action="store_true",
                   help="Include this machine (for testing with testcamera.py)")
    args = p.parse_args()

    try:
        data = run_scan(args)
    except KeyboardInterrupt:
        print("\n  Aborted.")
        return 130

    print_summary(data)

    filename = args.out or f"roguetell-{data['timestamp']:%Y%m%d-%H%M}.html"
    path = Path(filename).resolve()
    report.write_report(data, path)
    print(f"  Report: {path}")
    print()

    if not args.no_browser:
        try:
            webbrowser.open(path.as_uri())
        except Exception:
            pass

    return 0


if __name__ == "__main__":
    sys.exit(main())
