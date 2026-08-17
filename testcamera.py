#!/usr/bin/env python3
"""
testcamera.py - simulates an IP camera so you can verify the scanner
without owning a real one.

Starts three listeners:
  - RTSP on 8554  (answers OPTIONS with a Hikvision-like header)
  - HTTP on 8080  (answers with WWW-Authenticate and a camera title)
  - ONVIF WS-Discovery on 3702 (answers a Probe)

Usage:
    python testcamera.py                 # default ports
    python testcamera.py --rtsp 554      # ports below 1024 need admin
    python testcamera.py --no-onvif

Run it on this machine or another machine on the same network, then run
roguetell.py. The device should show up as a finding.

Copyright (C) 2026 Blodrobbsen. Licensed under AGPL-3.0.
"""

from __future__ import annotations

import argparse
import socket
import struct
import threading
import time
import uuid

STOP = threading.Event()

RTSP_REPLY = (
    "RTSP/1.0 200 OK\r\n"
    "CSeq: 1\r\n"
    "Server: Hikvision-Webs/1.0 (testcamera)\r\n"
    "Public: OPTIONS, DESCRIBE, SETUP, TEARDOWN, PLAY\r\n\r\n"
)

HTTP_BODY = (
    "<html><head><title>IPCamera Login</title></head>"
    "<body>Test camera</body></html>"
)

HTTP_REPLY = (
    "HTTP/1.1 401 Unauthorized\r\n"
    'WWW-Authenticate: Digest realm="IPCamera", qop="auth"\r\n'
    "Server: Hikvision-Webs/1.0\r\n"
    f"Content-Length: {len(HTTP_BODY)}\r\n"
    "Connection: close\r\n\r\n"
) + HTTP_BODY


def tcp_listener(port: int, reply: str, label: str) -> None:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(16)
        s.settimeout(1.0)
    except OSError as err:
        print(f"  [{label}] could not bind port {port}: {err}")
        if port < 1024:
            print("       Ports below 1024 require administrator/root.")
        return

    print(f"  [{label}] listening on port {port}")
    while not STOP.is_set():
        try:
            client, addr = s.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            client.settimeout(2.0)
            try:
                client.recv(2048)
            except OSError:
                pass
            client.sendall(reply.encode())
            print(f"  [{label}] answered {addr[0]}")
        except OSError:
            pass
        finally:
            client.close()
    s.close()


ONVIF_MATCH = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
 xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<s:Header>
<a:MessageID>uuid:{mid}</a:MessageID>
<a:RelatesTo>{relates}</a:RelatesTo>
<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>
<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</a:Action>
</s:Header>
<s:Body><d:ProbeMatches><d:ProbeMatch>
<a:EndpointReference><a:Address>urn:uuid:{eid}</a:Address></a:EndpointReference>
<d:Types>dn:NetworkVideoTransmitter</d:Types>
<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/TestCamera onvif://www.onvif.org/location/room</d:Scopes>
<d:XAddrs>http://{ip}:8080/onvif/device_service</d:XAddrs>
<d:MetadataVersion>1</d:MetadataVersion>
</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"""


def onvif_listener() -> None:
    group = "239.255.255.250"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", 3702))
        mreq = struct.pack("4sl", socket.inet_aton(group), socket.INADDR_ANY)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        s.settimeout(1.0)
    except OSError as err:
        print(f"  [ONVIF] could not bind 3702: {err}")
        return

    # Our own IP for XAddrs
    try:
        h = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        h.connect(("8.8.8.8", 80))
        my_ip = h.getsockname()[0]
        h.close()
    except OSError:
        my_ip = "127.0.0.1"

    eid = uuid.uuid4()
    print(f"  [ONVIF] listening on 239.255.255.250:3702 (XAddrs -> {my_ip})")

    while not STOP.is_set():
        try:
            data, sender = s.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            break

        text = data.decode("utf-8", errors="replace")
        if "Probe" not in text:
            continue

        relates = ""
        start = text.find("<w:MessageID>")
        if start == -1:
            start = text.find("<a:MessageID>")
        if start != -1:
            end = text.find("<", start + 13)
            relates = text[start + 13:end] if end != -1 else ""

        reply = ONVIF_MATCH.format(
            mid=uuid.uuid4(), relates=relates, eid=eid, ip=my_ip)
        try:
            s.sendto(reply.encode(), sender)
            print(f"  [ONVIF] answered {sender[0]}")
        except OSError:
            pass
    s.close()


def main() -> None:
    p = argparse.ArgumentParser(description="Simulates an IP camera.")
    p.add_argument("--rtsp", type=int, default=8554)
    p.add_argument("--http", type=int, default=8080)
    p.add_argument("--no-onvif", action="store_true")
    args = p.parse_args()

    print("\n  testcamera - simulated IP camera")
    print("  " + "-" * 40)

    threads = [
        threading.Thread(target=tcp_listener, args=(args.rtsp, RTSP_REPLY, "RTSP"),
                         daemon=True),
        threading.Thread(target=tcp_listener, args=(args.http, HTTP_REPLY, "HTTP"),
                         daemon=True),
    ]
    if not args.no_onvif:
        threads.append(threading.Thread(target=onvif_listener, daemon=True))

    for t in threads:
        t.start()

    time.sleep(0.5)
    print("\n  Now run roguetell.py in another window. Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        STOP.set()
        print("\n  Stopped.\n")


if __name__ == "__main__":
    main()
