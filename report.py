"""
report.py - builds a standalone HTML report from the scan result.

The report is a single file with no external dependencies: no fonts, no CSS
frameworks, no network calls. It has to work in a hotel room with no
internet connection.

Copyright (C) 2026 Blodrobbsen. Licensed under AGPL-3.0.
See LICENSE for details.
"""

from __future__ import annotations

import html
from pathlib import Path
from string import Template

DASH = "\u2013"

LEVEL_TEXT = {
    "strong": "Strong indication",
    "moderate": "Worth checking",
    "weak": "Weak signal",
    "none": "No characteristics",
}

# Port knowledge. For each port: short name, which protocol it speaks, what
# it usually means, and what to look for when you open it.
# "kind" controls what kind of link the report builds:
#   web   -> clickable http(s)://
#   rtsp  -> copyable rtsp:// (a browser cannot open it, VLC can)
#   other -> no link, explanation only
PORT_INFO = {
    80:    ("HTTP", "web", "Web interface",
            "Cameras, routers, printers and NAS boxes all have web "
            "interfaces. Open it and look: a camera usually shows a login "
            "page with a model name, a live view, or the words 'IPC'/'NVR'."),
    81:    ("HTTP", "web", "Web interface (alternate port)",
            "Same as port 80. Moving the interface here is common on "
            "cameras and DVRs when port 80 is taken."),
    88:    ("HTTP", "web", "Web interface \u2013 common on Foscam",
            "Foscam and some other camera brands use this by default. "
            "Also used by Kerberos services on PCs."),
    443:   ("HTTPS", "web", "Encrypted web interface",
            "Like port 80, but encrypted. Your browser will likely warn "
            "about an invalid certificate \u2013 that is normal for local "
            "devices."),
    554:   ("RTSP", "rtsp", "Live video stream",
            "This is the standard port for video streaming. An open 554 is "
            "one of the strongest signs of a camera. Paste the rtsp address "
            "into VLC (Media \u2192 Open Network Stream) to see whether a "
            "picture actually appears."),
    1935:  ("RTMP", "other", "Video streaming (Flash legacy)",
            "Used for live streaming. Rarer on cameras today, but it turns "
            "up on older devices and on streaming boxes."),
    2020:  ("ONVIF", "web", "ONVIF service (alternate port)",
            "ONVIF is the camera industry's standard protocol. An open "
            "ONVIF port points strongly to a surveillance camera."),
    5000:  ("UPnP", "web", "UPnP or media service",
            "Common on media servers, Synology NAS boxes and smart TVs. "
            "Also used by development tools on PCs."),
    8000:  ("HTTP", "web", "Web interface \u2013 Hikvision uses this",
            "Hikvision cameras use 8000 for their SDK protocol. Also a "
            "common port for web servers and media servers generally."),
    8008:  ("Cast", "web", "Google Cast \u2013 usually a Chromecast or TV",
            "Google Cast uses this port. Normally a Chromecast, a smart TV "
            "with Cast built in, or a media box \u2013 not a camera. Useful "
            "for identifying what a device actually is."),
    8080:  ("HTTP", "web", "Web interface (very common alternate)",
            "The most common alternate web port there is. Used by "
            "everything from cameras to printers to development servers."),
    8081:  ("HTTP", "web", "Web interface (alternate port)",
            "Like 8080. Often used when a device runs two web services."),
    8554:  ("RTSP", "rtsp", "Live video stream (alternate port)",
            "Alternate RTSP port. Same meaning as 554 \u2013 an open port "
            "here means something is offering a video stream."),
    8888:  ("HTTP", "web", "Web interface (alternate port)",
            "Common alternate web port. Also used by some camera makers and "
            "by Jupyter servers on PCs."),
    8899:  ("DVR", "other", "Chinese DVR protocol",
            "This port is used by inexpensive Chinese recorders (DVR/NVR). "
            "An open 8899 alongside 34567 is a clear DVR fingerprint."),
    9000:  ("HTTP", "web", "Web interface or media service",
            "Broad usage: media servers, Portainer, SonarQube, admin panels "
            "and some TVs. Not a camera sign in itself. If nothing loads in "
            "the browser, the service probably does not speak HTTP."),
    10554: ("RTSP", "rtsp", "Live video stream (alternate port)",
            "Alternate RTSP port. Same meaning as 554."),
    34567: ("XMeye", "other", "XMeye / Dahua DVR protocol",
            "A strong fingerprint from inexpensive Chinese cameras and "
            "recorders that use the XMeye app. It does not speak HTTP, so "
            "the browser will show nothing \u2013 but the port itself is "
            "revealing."),
    37777: ("Dahua", "other", "Dahua DVR protocol",
            "Dahua's own protocol for recorders and cameras. Does not speak "
            "HTTP. An open port points strongly to Dahua equipment."),
    37778: ("Dahua", "other", "Dahua DVR (UDP pair)",
            "Accompanies 37777 on Dahua equipment."),
    49152: ("UPnP", "other", "Dynamic port \u2013 often UPnP",
            "The first port in the dynamic range. Common for UPnP and "
            "temporary services. Frequently seen on media servers, printers "
            "and smart TVs."),
    23:    ("Telnet", "other", "Telnet \u2013 unencrypted remote access",
            "Old and insecure. If this is open on an IoT device, that is a "
            "security problem in itself, camera or not."),
    5001:  ("HTTP", "web", "Web interface (alternate port)",
            "Used by Synology DSM over HTTPS and by various other services."),
    7001:  ("HTTP", "web", "Web interface (alternate port)",
            "Used among other things by Nx Witness video servers."),
    8001:  ("HTTP", "web", "Web interface (alternate port)",
            "Common on Samsung smart TVs and some cameras."),
    9001:  ("HTTP", "web", "Web interface (alternate port)",
            "Broad usage, including Supervisor and some media servers."),
    9999:  ("Misc", "other", "Various services",
            "Used by many different programs, including TP-Link Kasa."),
    50000: ("Misc", "other", "Various services",
            "Broad usage. No single clear meaning."),
}

# Short name per port, used where space is tight (tables and port lists)
PORT_NAME = {p: info[0] for p, info in PORT_INFO.items()}


def e(text) -> str:
    """HTML escape. Returns an empty string for None, so callers can use
    `e(x) or DASH` without double-escaping entities."""
    if text is None:
        return ""
    return html.escape(str(text))


# --------------------------------------------------------------------------
# Components
# --------------------------------------------------------------------------

def _coverage_map(data: dict) -> str:
    aps = data.get("access_points", [])
    covered = [
        ("Devices on this network", not data["isolated"],
         "ARP mapping of the whole subnet"),
        ("ONVIF advertising", True,
         "WS-Discovery to 239.255.255.250:3702"),
        ("mDNS and SSDP", True,
         "Devices that advertise services"),
        ("Open ports and banners", True,
         f"{data['port_count']} ports per host"),
        ("Vendor from MAC", data.get("oui_ok", False),
         "Lookup against the IEEE database"),
        ("Nearby access points", bool(aps),
         f"{len(aps)} networks recorded" if aps else "No data available"),
    ]
    if data.get("firewall_suspected"):
        covered.append(
            ("Ping replies on this machine", False,
             "Your firewall is likely blocking replies \u2013 run firewall_setup.py"))

    uncovered = [
        ("Clients on other networks", "Requires monitor mode and an external USB adapter"),
        ("5 GHz traffic", "Requires a dual-band adapter in monitor mode"),
        ("Analogue transmitters", "Requires an SDR receiver"),
        ("Cameras with a memory card", "Transmit nothing \u2013 only a physical search helps"),
        ("Wired camera on its own VLAN", "Not reachable from this network"),
    ]

    parts = []
    for name, ok, detail in covered:
        cls = "covered" if ok else "gap"
        mark = "&#10003;" if ok else "&#8213;"
        parts.append(
            f'<div class="c-cell {cls}"><span class="c-mark">{mark}</span>'
            f'<span class="c-name">{e(name)}</span>'
            f'<span class="c-detail">{e(detail)}</span></div>'
        )
    for name, detail in uncovered:
        parts.append(
            f'<div class="c-cell gap"><span class="c-mark">&#8213;</span>'
            f'<span class="c-name">{e(name)}</span>'
            f'<span class="c-detail">{e(detail)}</span></div>'
        )
    return "\n".join(parts)


def _checklist(device: dict) -> str:
    """
    Builds the 'how to check this' section: one row per open port with a
    clickable link where that makes sense, what the port means, and what to
    look for. Without this the user is left with a port number and no idea
    what to do with it.
    """
    ports = device.get("open_ports", [])
    if not ports:
        return ""

    ip = device["ip"]
    has_banner = {str(p) for p in device.get("banners", {})}
    rows = []

    for p in ports:
        name, kind, what, explanation = PORT_INFO.get(
            p, ("Unknown", "other", "Unknown service",
                "No known standard use for this port. That it is open only "
                "means something is listening there."))

        if kind == "web":
            scheme = "https" if p == 443 else "http"
            url = f"{scheme}://{ip}:{p}/"
            action = (f'<a class="k-link" href="{e(url)}" '
                      f'target="_blank" rel="noopener noreferrer">Open in browser</a>')
            if p != 443:
                alt = f"https://{ip}:{p}/"
                action += (f'<a class="k-link secondary" href="{e(alt)}" '
                           f'target="_blank" rel="noopener noreferrer">Try HTTPS</a>')
        elif kind == "rtsp":
            url = f"rtsp://{ip}:{p}/"
            action = (f'<code class="k-copy">{e(url)}</code>'
                      '<span class="k-hint">Paste into VLC: '
                      'Media \u2192 Open Network Stream</span>')
        else:
            action = ('<span class="k-none">No browser link \u2013 '
                      'this service does not speak HTTP</span>')

        # Did we get a reply when we asked? That says a lot - but only for
        # ports where an HTTP/RTSP reply was expected in the first place.
        if str(p) in has_banner:
            reply = '<span class="k-reply yes">Replied when asked</span>'
        elif kind in ("web", "rtsp"):
            reply = ('<span class="k-reply no">No readable reply '
                     '\u2013 open it yourself and see</span>')
        else:
            reply = ""

        rows.append(f"""
        <div class="k-row">
          <div class="k-port">{p}<i>{e(name)}</i></div>
          <div class="k-body">
            <div class="k-what">{e(what)}</div>
            <div class="k-explain">{e(explanation)}</div>
            {reply}
            <div class="k-action">{action}</div>
          </div>
        </div>""")

    return ('<details class="check" open><summary>How to check this device</summary>'
            + "".join(rows) + "</details>")


def _finding_card(device: dict) -> str:
    ports = "".join(
        f'<span class="port">{p}'
        + (f'<i>\u2009/\u2009{PORT_NAME[p]}</i>' if p in PORT_NAME else "")
        + "</span>"
        for p in device["open_ports"]
    ) or "none"

    reasons = "".join(f"<li>{e(r)}</li>" for r in device["reasons"])

    banner_block = ""
    if device["banners"]:
        parts = []
        for port, text in sorted(device["banners"].items(),
                                 key=lambda x: str(x[0])):
            parts.append(
                f'<div class="b-port">port {e(port)}</div>'
                f'<pre class="b-text">{e(text)}</pre>'
            )
        banner_block = (
            '<details class="banner"><summary>Raw reply from the device</summary>'
            + "".join(parts) + "</details>"
        )

    onvif = ""
    if device["onvif"]:
        scopes = ", ".join(device.get("onvif_scopes", [])[:6])
        onvif = (
            '<div class="onvif-row">ONVIF service: '
            f'<code>{e(device["onvif_url"] or "address not provided")}</code>'
            + (f'<div class="scope">{e(scopes)}</div>' if scopes else "")
            + "</div>"
        )

    note = f'<div class="note">{e(device["note"])}</div>' if device["note"] else ""
    check = _checklist(device)

    return f"""
    <article class="finding l-{device['level']}">
      <header class="f-top">
        <div class="f-ip">{e(device['ip'])}</div>
        <div class="f-level">{e(LEVEL_TEXT[device['level']])}</div>
      </header>
      <div class="f-meta">
        <div><span>MAC</span><code>{e(device['mac']) or DASH}</code></div>
        <div><span>Vendor</span><code>{e(device['vendor']) or 'unknown'}</code></div>
        <div><span>Name</span><code>{e(device['name']) or DASH}</code></div>
        <div><span>Ports</span><code>{ports}</code></div>
      </div>
      {onvif}
      <ul class="f-reasons">{reasons}</ul>
      {note}
      {check}
      {banner_block}
    </article>"""


def _inventory_rows(devices: list[dict]) -> str:
    """
    The inventory table. Port numbers are clickable where the port speaks
    HTTP, so that devices which were NOT flagged can also be investigated
    with one click. Without this the user has to type the address by hand
    for the one device he actually wonders about.
    """
    rows = []
    for d in devices:
        bits = []
        for p in d["open_ports"]:
            kind = PORT_INFO.get(p, (None, "other"))[1]
            if kind == "web":
                scheme = "https" if p == 443 else "http"
                url = f"{scheme}://{d['ip']}:{p}/"
                bits.append(
                    f'<a class="t-portlink" href="{e(url)}" target="_blank" '
                    f'rel="noopener noreferrer" title="Open {e(url)}">{p}</a>')
            else:
                bits.append(f'<span class="t-portplain" '
                            f'title="Does not speak HTTP">{p}</span>')
        ports = " ".join(bits) or DASH

        rows.append(f"""
        <tr class="l-{d['level']}">
          <td class="t-ip">{e(d['ip'])}{' <em>router</em>' if d['is_gateway'] else ''}</td>
          <td class="t-mac">{e(d['mac']) or DASH}</td>
          <td>{e(d['vendor']) or DASH}</td>
          <td class="t-ports">{ports}</td>
          <td class="t-points">{d['points']}</td>
        </tr>""")
    return "".join(rows)


def _ap_rows(aps: list[dict]) -> str:
    if not aps:
        return ('<tr><td colspan="4" class="empty">No data. Requires a Wi-Fi '
                'adapter and does not work on a wired connection.</td></tr>')
    rows = []
    for a in aps[:40]:
        rows.append(f"""
        <tr>
          <td>{e(a['ssid'])}</td>
          <td class="t-mac">{e(', '.join(a['bssid'][:2])) or DASH}</td>
          <td>{e(a.get('vendor')) or DASH}</td>
          <td>{e(a.get('signal')) or DASH}</td>
        </tr>""")
    return "".join(rows)


# --------------------------------------------------------------------------
# Report generation
# --------------------------------------------------------------------------

def write_report(data: dict, path: Path) -> Path:
    devices = data["devices"]
    hits = [d for d in devices if d["level"] in ("strong", "moderate")]
    strong = [d for d in hits if d["level"] == "strong"]

    if data["isolated"]:
        v_class = "v-unknown"
        v_number = "?"
        v_text = "The scan cannot see anything"
        v_sub = ("This network hides devices from each other. The result "
                 "says nothing about whether a camera is present.")
    elif strong:
        v_class = "v-flag"
        v_number = str(len(hits))
        v_text = "Camera characteristics found"
        v_sub = ("At least one device behaves like a network camera. "
                 "See the details below and check physically.")
    elif hits:
        v_class = "v-amber"
        v_number = str(len(hits))
        v_text = "Devices worth checking"
        v_sub = ("No certain hits, but something stands out enough to "
                 "deserve a look.")
    else:
        v_class = "v-clear"
        v_number = "0"
        v_text = "No camera characteristics"
        v_sub = ("No device on this network behaves like a camera. "
                 "Note what the scan does not cover, below.")

    warning_block = ""
    if data["warning"]:
        warning_block = f'<div class="warning">{e(data["warning"])}</div>'

    findings = "".join(_finding_card(d) for d in hits) or (
        '<p class="no-findings">No device reached the threshold to be '
        'reported as a finding. The full inventory is below.</p>'
    )

    html_out = TEMPLATE.substitute(
        time=e(f"{data['timestamp']:%d %b %Y at %H:%M}"),
        network=e(data["network"]),
        my_ip=e(data["my_ip"]),
        gateway=e(data["gateway"] or "unknown"),
        duration=f"{data['duration']:.0f} s",
        mode="Thorough" if data["thorough"] else "Standard",
        count=str(len(devices)),
        v_class=v_class,
        v_number=v_number,
        v_text=e(v_text),
        v_sub=e(v_sub),
        warning=warning_block,
        coverage=_coverage_map(data),
        findings=findings,
        inventory=_inventory_rows(devices),
        aps=_ap_rows(data["access_points"]),
    )

    path.write_text(html_out, encoding="utf-8")
    return path


TEMPLATE = Template("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RogueTell $time</title>
<style>
  :root {
    --base:   #E4E9EE;
    --panel:  #FBFCFD;
    --ink:    #0F161E;
    --muted:  #57677A;
    --line:   #C2CCD7;
    --stamp:  #0A5580;
    --flag:   #A4321C;
    --amber:  #8F6100;
    --clear:  #1B6349;
    --mono: ui-monospace, "SF Mono", "Cascadia Mono", "Segoe UI Mono",
            Consolas, "Liberation Mono", monospace;
    --sans: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif;
  }

  * { box-sizing: border-box; }

  body {
    margin: 0;
    padding: 32px 20px 96px;
    background: var(--base);
    color: var(--ink);
    font-family: var(--mono);
    font-size: 13px;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }

  .sheet { max-width: 900px; margin: 0 auto; }

  /* ---------- Header ---------- */
  .head {
    background: var(--panel);
    border: 1px solid var(--line);
    border-top: 3px solid var(--stamp);
    padding: 26px 28px 22px;
  }
  .head h1 {
    margin: 0;
    font-size: 26px;
    font-weight: 600;
    letter-spacing: -0.02em;
  }
  .subtitle {
    margin: 4px 0 22px;
    color: var(--muted);
    font-size: 12px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }
  .fields {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    background: var(--panel);
    border: 1px solid var(--line);
    border-width: 1px 0 0 1px;
  }
  .fields > div {
    padding: 9px 11px;
    border: 0 solid var(--line);
    border-width: 0 1px 1px 0;
  }
  .fields dt {
    margin: 0 0 2px;
    font-size: 10px;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: var(--muted);
  }
  .fields dd { margin: 0; font-size: 13px; font-variant-numeric: tabular-nums; }

  /* ---------- Verdict ---------- */
  .verdict {
    display: flex;
    align-items: center;
    gap: 24px;
    margin-top: 16px;
    padding: 24px 28px;
    background: var(--panel);
    border: 1px solid var(--line);
    border-left: 6px solid var(--stamp);
  }
  .v-number {
    font-size: 62px;
    font-weight: 600;
    line-height: 0.9;
    letter-spacing: -0.045em;
    font-variant-numeric: tabular-nums;
    color: var(--stamp);
  }
  .v-text { font-size: 19px; font-weight: 600; letter-spacing: -0.015em; }
  .v-sub {
    margin-top: 5px;
    font-family: var(--sans);
    font-size: 13.5px;
    color: var(--muted);
    max-width: 54ch;
  }
  .v-flag    { border-left-color: var(--flag); }
  .v-flag    .v-number { color: var(--flag); }
  .v-amber   { border-left-color: var(--amber); }
  .v-amber   .v-number { color: var(--amber); }
  .v-clear   { border-left-color: var(--clear); }
  .v-clear   .v-number { color: var(--clear); }
  .v-unknown { border-left-color: var(--muted); }
  .v-unknown .v-number { color: var(--muted); }

  .warning {
    margin-top: 16px;
    padding: 14px 18px;
    background: #FBF3E2;
    border: 1px solid #D9C48D;
    border-left: 4px solid var(--amber);
    font-family: var(--sans);
    font-size: 13.5px;
  }

  /* ---------- Sections ---------- */
  section { margin-top: 34px; }
  h2 {
    margin: 0 0 4px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.13em;
    text-transform: uppercase;
    color: var(--muted);
  }
  .h-note {
    margin: 0 0 14px;
    font-family: var(--sans);
    font-size: 13px;
    color: var(--muted);
    max-width: 66ch;
  }

  /* ---------- Coverage map ---------- */
  .coverage {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(215px, 1fr));
    background: var(--panel);
    border: 1px solid var(--line);
    border-width: 1px 0 0 1px;
  }
  .c-cell {
    display: grid;
    grid-template-columns: 18px 1fr;
    grid-template-rows: auto auto;
    column-gap: 8px;
    padding: 12px 13px;
    background: var(--panel);
    border: 0 solid var(--line);
    border-width: 0 1px 1px 0;
  }
  .c-mark { grid-row: 1 / 3; font-size: 13px; line-height: 1.4; }
  .c-name { font-size: 12.5px; font-weight: 600; }
  .c-detail {
    grid-column: 2;
    font-family: var(--sans);
    font-size: 11.5px;
    color: var(--muted);
    line-height: 1.4;
  }
  .c-cell.covered .c-mark { color: var(--clear); }
  .c-cell.gap {
    background:
      repeating-linear-gradient(-45deg,
        transparent 0 6px,
        rgba(87,103,122,0.11) 6px 7px),
      var(--panel);
  }
  .c-cell.gap .c-mark { color: var(--muted); }
  .c-cell.gap .c-name { color: var(--muted); font-weight: 500; }

  /* ---------- Findings ---------- */
  .finding {
    background: var(--panel);
    border: 1px solid var(--line);
    border-left: 5px solid var(--muted);
    padding: 18px 20px;
    margin-bottom: 12px;
  }
  .finding.l-strong   { border-left-color: var(--flag); }
  .finding.l-moderate { border-left-color: var(--amber); }

  .f-top {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 16px;
    flex-wrap: wrap;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--line);
  }
  .f-ip { font-size: 21px; font-weight: 600; letter-spacing: -0.02em; }
  .f-level {
    font-size: 10px;
    letter-spacing: 0.11em;
    text-transform: uppercase;
    font-weight: 600;
    padding: 3px 9px;
    border: 1px solid currentColor;
  }
  .l-strong   .f-level { color: var(--flag); }
  .l-moderate .f-level { color: var(--amber); }

  .f-meta {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 10px 20px;
    padding: 13px 0;
  }
  .f-meta span {
    display: block;
    font-size: 10px;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: var(--muted);
  }
  .f-meta code { font-size: 12.5px; word-break: break-all; }
  .f-meta .port {
    display: inline-block;
    white-space: nowrap;
    margin: 0 0.85em 2px 0;
  }
  .f-meta .port i { font-style: normal; color: var(--muted); }

  .onvif-row {
    padding: 10px 12px;
    margin-bottom: 12px;
    background: #E9F1F6;
    border-left: 3px solid var(--stamp);
    font-size: 12px;
  }
  .onvif-row code { word-break: break-all; }
  .scope { margin-top: 4px; color: var(--muted); font-size: 11.5px; }

  .f-reasons { margin: 0; padding-left: 17px; font-family: var(--sans); font-size: 13.5px; }
  .f-reasons li { margin-bottom: 3px; }

  .note {
    margin-top: 11px;
    padding: 8px 11px;
    background: var(--base);
    font-family: var(--sans);
    font-size: 12.5px;
    color: var(--muted);
  }

  /* ---------- Per-port checklist ---------- */
  .check {
    margin-top: 14px;
    border-top: 1px solid var(--line);
    padding-top: 12px;
  }
  .check > summary {
    cursor: pointer;
    font-size: 11px;
    letter-spacing: 0.07em;
    text-transform: uppercase;
    color: var(--stamp);
    font-weight: 600;
    margin-bottom: 10px;
  }
  .k-row {
    display: grid;
    grid-template-columns: 74px 1fr;
    gap: 14px;
    padding: 12px 0;
    border-bottom: 1px solid #E7ECF1;
  }
  .k-row:last-child { border-bottom: none; padding-bottom: 0; }
  .k-port {
    font-size: 17px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    letter-spacing: -0.02em;
    line-height: 1.2;
  }
  .k-port i {
    display: block;
    font-style: normal;
    font-size: 10px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--muted);
    font-weight: 500;
    margin-top: 2px;
  }
  .k-what { font-size: 13px; font-weight: 600; margin-bottom: 3px; }
  .k-explain {
    font-family: var(--sans);
    font-size: 12.5px;
    color: var(--muted);
    line-height: 1.45;
    max-width: 62ch;
  }
  .k-reply {
    display: inline-block;
    margin-top: 7px;
    font-family: var(--sans);
    font-size: 11.5px;
  }
  .k-reply.yes { color: var(--clear); }
  .k-reply.yes::before { content: "\\2713\\00a0"; }
  .k-reply.no  { color: var(--muted); }
  .k-reply.no::before  { content: "\\2014\\00a0"; }

  .k-action { margin-top: 9px; }
  .k-link {
    display: inline-block;
    padding: 5px 12px;
    margin: 0 7px 5px 0;
    background: var(--stamp);
    color: #fff;
    text-decoration: none;
    font-size: 11.5px;
    letter-spacing: 0.02em;
    border: 1px solid var(--stamp);
  }
  .k-link:hover { background: #084566; }
  .k-link.secondary { background: transparent; color: var(--stamp); }
  .k-link.secondary:hover { background: #E9F1F6; }
  .k-copy {
    display: inline-block;
    padding: 5px 10px;
    background: #EDF1F5;
    border: 1px solid var(--line);
    font-size: 12px;
    user-select: all;
    word-break: break-all;
  }
  .k-hint {
    display: block;
    margin-top: 4px;
    font-family: var(--sans);
    font-size: 11.5px;
    color: var(--muted);
  }
  .k-none {
    font-family: var(--sans);
    font-size: 11.5px;
    color: var(--muted);
    font-style: italic;
  }

  .banner { margin-top: 13px; border-top: 1px solid var(--line); padding-top: 10px; }
  .banner summary {
    cursor: pointer;
    font-size: 11px;
    letter-spacing: 0.07em;
    text-transform: uppercase;
    color: var(--stamp);
  }
  .b-port {
    margin-top: 10px;
    font-size: 10px;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: var(--muted);
  }
  .b-text {
    margin: 4px 0 0;
    padding: 10px 12px;
    background: #EDF1F5;
    border: 1px solid var(--line);
    font-size: 11.5px;
    line-height: 1.45;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .no-findings {
    padding: 20px;
    background: var(--panel);
    border: 1px solid var(--line);
    font-family: var(--sans);
    color: var(--muted);
    margin: 0;
  }

  /* ---------- Glossary ---------- */
  .glossary {
    background: var(--panel);
    border: 1px solid var(--line);
  }
  .g-row {
    display: grid;
    grid-template-columns: 190px 1fr;
    gap: 18px;
    padding: 13px 18px;
    border-bottom: 1px solid #E7ECF1;
    border-left: 4px solid transparent;
  }
  .g-row:last-child { border-bottom: none; }
  .g-row.strong   { border-left-color: var(--flag); }
  .g-row.moderate { border-left-color: var(--amber); }
  .g-row.weak     { border-left-color: var(--line); }
  .g-name { font-size: 12.5px; font-weight: 600; }
  .g-text {
    font-family: var(--sans);
    font-size: 13px;
    color: var(--muted);
    line-height: 1.5;
    max-width: 68ch;
  }

  /* ---------- Tables ---------- */
  table {
    width: 100%;
    border-collapse: collapse;
    background: var(--panel);
    border: 1px solid var(--line);
    font-size: 12.5px;
  }
  th {
    text-align: left;
    padding: 9px 11px;
    font-size: 10px;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: var(--muted);
    font-weight: 600;
    border-bottom: 1px solid var(--line);
    white-space: nowrap;
  }
  td { padding: 8px 11px; border-bottom: 1px solid #E7ECF1; vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  .t-ip, .t-mac, .t-ports, .t-points { font-variant-numeric: tabular-nums; }
  .t-ip em { font-style: normal; font-size: 10px; color: var(--muted); }
  .t-mac { color: var(--muted); }
  .t-ports { color: var(--muted); word-break: break-all; }
  .t-portlink {
    color: var(--stamp);
    text-decoration: none;
    border-bottom: 1px solid currentColor;
    margin-right: 3px;
  }
  .t-portlink:hover { background: #E9F1F6; }
  .t-portplain { margin-right: 3px; }
  .t-points { text-align: right; }
  tr.l-strong   .t-points { color: var(--flag); font-weight: 600; }
  tr.l-moderate .t-points { color: var(--amber); font-weight: 600; }
  .empty { color: var(--muted); font-family: var(--sans); }
  .table-wrap { overflow-x: auto; }

  /* ---------- Next steps ---------- */
  .steps {
    background: var(--panel);
    border: 1px solid var(--line);
    padding: 20px 24px;
    font-family: var(--sans);
    font-size: 13.5px;
  }
  .steps ul { margin: 0; padding-left: 19px; }
  .steps li { margin-bottom: 7px; }
  .steps li:last-child { margin-bottom: 0; }
  .steps strong { font-weight: 600; }

  footer {
    margin-top: 36px;
    padding-top: 16px;
    border-top: 1px solid var(--line);
    font-size: 11.5px;
    color: var(--muted);
    font-family: var(--sans);
  }

  @media (max-width: 620px) {
    body { padding: 18px 12px 60px; font-size: 12.5px; }
    .head, .verdict { padding: 18px 16px; }
    .verdict { flex-direction: column; align-items: flex-start; gap: 12px; }
    .v-number { font-size: 48px; }
    .g-row { grid-template-columns: 1fr; gap: 4px; }
    .k-row { grid-template-columns: 1fr; gap: 6px; }
  }

  @media print {
    body { background: #fff; padding: 0; }
    .head, .verdict, .finding, table, .steps { border-color: #999; }
    details { display: none; }
  }
</style>
</head>
<body>
<div class="sheet">

  <header class="head">
    <h1>RogueTell</h1>
    <p class="subtitle">Scan for network-connected cameras</p>
    <dl class="fields">
      <div><dt>Run</dt><dd>$time</dd></div>
      <div><dt>Network</dt><dd>$network</dd></div>
      <div><dt>My address</dt><dd>$my_ip</dd></div>
      <div><dt>Router</dt><dd>$gateway</dd></div>
      <div><dt>Devices</dt><dd>$count</dd></div>
      <div><dt>Duration</dt><dd>$duration</dd></div>
      <div><dt>Mode</dt><dd>$mode</dd></div>
    </dl>
  </header>

  <div class="verdict $v_class">
    <div class="v-number">$v_number</div>
    <div>
      <div class="v-text">$v_text</div>
      <div class="v-sub">$v_sub</div>
    </div>
  </div>

  $warning

  <section>
    <h2>What this scan covered</h2>
    <p class="h-note">Hatched cells were not examined. A negative result
      applies only within the solid cells &#8211; read the list before
      concluding that the room is clean.</p>
    <div class="coverage">
      $coverage
    </div>
  </section>

  <section>
    <h2>Findings</h2>
    $findings
  </section>

  <section>
    <h2>What the findings mean</h2>
    <p class="h-note">Not all signals carry the same weight. Here is what
      each characteristic actually tells you.</p>
    <div class="glossary">
      <div class="g-row strong">
        <div class="g-name">ONVIF reply</div>
        <div class="g-text">The device answered when asked whether it is a
          network camera. ONVIF is the camera industry's own standard, and in
          practice only cameras and recorders answer. Close to proof.</div>
      </div>
      <div class="g-row strong">
        <div class="g-name">RTSP reply</div>
        <div class="g-text">The device confirmed that it offers a video
          stream. Paste the rtsp address into VLC to see whether a picture
          actually appears &#8211; then you know for certain.</div>
      </div>
      <div class="g-row moderate">
        <div class="g-name">DVR protocol port</div>
        <div class="g-text">Ports 34567 and 37777 are used by inexpensive
          recorders from Dahua and the XMeye family. They do not speak HTTP,
          so the browser shows nothing &#8211; but the port itself is
          revealing.</div>
      </div>
      <div class="g-row moderate">
        <div class="g-name">Camera vendor in MAC</div>
        <div class="g-text">The first half of a MAC address reveals who made
          the network chip. If it matches Hikvision, Dahua or Axis, it is
          worth investigating. Note that manufacturers such as Xiaomi and
          TP-Link make all sorts of things, so they count for little on
          their own.</div>
      </div>
      <div class="g-row weak">
        <div class="g-name">Open web port</div>
        <div class="g-text">Cameras have web interfaces &#8211; but so do
          printers, routers, TVs and NAS boxes. On its own it says little.
          Click through and see what meets you.</div>
      </div>
      <div class="g-row weak">
        <div class="g-name">No open ports</div>
        <div class="g-text">The device is not listening on anything. A camera
          streaming video must have an open channel to deliver the picture
          through, so a silent device is rarely an active camera. Often a
          phone, watch or other gadget asleep.</div>
      </div>
    </div>
  </section>

  <section>
    <h2>All devices</h2>
    <div class="table-wrap">
    <table>
      <thead><tr>
        <th>Address</th><th>MAC</th><th>Vendor</th>
        <th>Open ports</th><th>Score</th>
      </tr></thead>
      <tbody>$inventory</tbody>
    </table>
    </div>
  </section>

  <section>
    <h2>Nearby wireless networks</h2>
    <p class="h-note">Access points only. The clients behind them &#8211;
      where a hidden camera typically sits &#8211; are not visible without
      monitor mode.</p>
    <div class="table-wrap">
    <table>
      <thead><tr><th>SSID</th><th>BSSID</th><th>Vendor</th><th>Signal</th></tr></thead>
      <tbody>$aps</tbody>
    </table>
    </div>
  </section>

  <section>
    <h2>Next steps</h2>
    <div class="steps">
      <ul>
        <li><strong>Search physically where the scan is blind.</strong> Turn
          off the lights, sweep with a flashlight and look for retroreflection
          from lenses &#8211; a small, sharp point that follows you as you
          move. Check smoke detectors, chargers, wall clocks, speakers and
          air vents.</li>
        <li><strong>Test the devices that were flagged.</strong> Use the
          links above. Many cameras show their login page without further
          ado.</li>
        <li><strong>Run the scan several times.</strong> Devices in power
          saving mode do not always answer the first time.</li>
        <li><strong>If you find something:</strong> leave it untouched,
          photograph it where it stands, and contact the police. Covert
          filming in private spaces is a criminal offence in most
          jurisdictions.</li>
      </ul>
    </div>
  </section>

  <footer>
    This report covers devices reachable from the network you were connected
    to. Cameras that store locally, sit on a different network, or transmit
    over analogue radio cannot be detected by this method.
  </footer>

</div>
</body>
</html>
""")
