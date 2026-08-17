# RogueTell

Finds network-connected cameras on a local network and writes an HTML report.
Built to be taken along to hotel rooms and short-term rentals.

A *rogue* is an unauthorized device on a network. A *tell* is the involuntary
signal that gives away someone who is hiding something. This tool looks for
rogue devices that tell on themselves.

No dependencies beyond Python 3.9+. No nmap, no Npcap, no GPL-encumbered
libraries — the whole stack is permissively licensed at the dependency level.

---

## Quick start

In PowerShell, from the folder where the files live:

```powershell
.\start.ps1
```

That walks you through the whole first run in order: checks Python, adds the
firewall exception, offers a test against the simulated camera, and finally
runs the real scan.

If PowerShell blocks the script with an "execution policy" message, run this
once (it applies only to your own user and only to local scripts):

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

If Windows still refuses because the files were downloaded from the internet:

```powershell
Get-ChildItem -Recurse | Unblock-File
```

---

## Manual use

```
python roguetell.py
```

Scans the subnet you are on and opens the report in your browser.

| Flag | Effect |
|---|---|
| `--net 192.168.1.0/24` | Scan a specific subnet |
| `--fast` | Skip the ping sweep (faster, slightly less coverage) |
| `--thorough` | 28 ports instead of 16, longer timeout |
| `--include-self` | Include the machine you are running from |
| `--out report.html` | Choose the filename |
| `--no-browser` | Do not open the report automatically |

The first run downloads the IEEE vendor database (~3 MB) and caches it for
90 days. Without internet it falls back to a short offline list, and vendor
identification is correspondingly weaker.

---

## Verify that it works

Start the simulated camera in one window:

```
python testcamera.py
```

It opens RTSP on 8554, HTTP on 8080 with a camera login dialog, and answers
ONVIF WS-Discovery. Then, in another window:

```
python roguetell.py --include-self
```

The device should appear as a **strong indication**. If you get no hit, the
problem is the scanner or your firewall — not the network. This matters:
an untested scanner that reports "clean" tells you nothing.

Run testcamera.py from a different machine on the same network for a more
realistic check. Additional cross-checks: compare against the DHCP client
list in your router, and against a tool like Fing on your phone. Devices they
find that you do not are false negatives, and the most important thing to
eliminate.

---

## If the scan comes up empty (Windows)

The Windows firewall blocks incoming ping replies by default. That can make
the scan show an empty result even when the network is full of devices — a
false "the room is clean". The scanner detects this itself: if it found
devices via ARP but received no ping replies, it says so in the report.

Fix it with the one-time setup:

```
python firewall_setup.py
```

This adds one firewall rule on your own machine that lets it answer pings it
asked for. It opens no outward port, disables nothing, and touches no other
machine. The rule deliberately applies only to private and domain networks,
not public ones. Undo at any time:

```
python firewall_setup.py --undo
```

Requires administrator. Right-click your terminal and choose "Run as
administrator". Alternatively, run the scanner itself as administrator each
time.

On Linux and macOS this is not needed; run the scanner with `sudo` if ping
replies are missing.

---

## How it works

| Method | What it reveals |
|---|---|
| ONVIF WS-Discovery | Conforming cameras answer for themselves — close to proof |
| UDP poke + ARP table | MAC address for everything on the segment, including devices that ignore ping |
| mDNS and SSDP | Devices that advertise services |
| TCP connect scan | Open ports, including RTSP and DVR protocols |
| Banner grabbing | What is actually listening — Server header, auth realm, page title |
| IEEE OUI lookup | Manufacturer from the MAC prefix |

Findings are scored. An ONVIF reply, an RTSP stream and a camera manufacturer
in the MAC weigh heavily; an IoT manufacturer and an open web port weigh
little. The threshold is set so that printers, Chromecasts and routers do not
trigger.

Every keyword is matched on **word boundaries**. Plain substring matching
produced false hits — `acti` matched ActionTec, `ring` matched Engineering,
`nest` matched Ernest.

---

## Status and known gaps

This is an early release. What has and has not been verified:

- **Tested** end-to-end against a simulated camera (`testcamera.py`), which
  exercises the full chain: ONVIF probe, port scan, banner grab, scoring,
  report. Scoring is calibrated against a set of real vendor strings so that
  printers, Chromecasts, routers and phones do not trigger.
- **Not yet tested against a real camera.** The simulator answers the way I
  expect a camera to answer. Real hardware may differ. If you test against
  actual camera hardware, a report of the result would be genuinely useful.
- **Developed and run on Windows.** The code paths for Linux and macOS exist
  and are written carefully, but are less exercised.
- **No automated test suite yet.** Verification so far has been manual.

Bug reports and results from real-world use are welcome via Issues.

---

## What this tool does not see

This is also stated at the top of every report, because a negative result is
worthless if you do not know what was not checked:

- **Cameras on a different network.** If the host puts the camera on their own
  Wi-Fi and gives you the guest network, you are invisible to each other.
  Detecting that requires monitor mode and an external USB adapter
  (MT7612U is a better choice than AR9271 — the latter is 2.4 GHz only).
- **Client isolation.** Common in hotels. You will only see the router. The
  tool detects this and says so.
- **Cameras with a memory card and no network connection.** They transmit
  nothing.
- **Analogue transmitters.** Requires an SDR.
- **5 GHz traffic** when using monitor mode with a 2.4 GHz adapter.

Always combine this with a physical search. Turn off the lights and look for
retroreflection from lenses with a flashlight.

---

## License

Copyright (C) 2026 Blodrobbsen.

RogueTell is licensed under the **GNU Affero General Public License v3.0**
(AGPL-3.0). See [LICENSE](LICENSE) for the full text.

In short: you may use, study, modify and share this freely. If you distribute
a modified version — or run it as a network service — you must make your
source available under the same license.

### Commercial licensing

If you want to build a closed-source or proprietary product on RogueTell, the
AGPL's copyleft requirement will not suit you. A separate commercial license
is available that waives it. Get in touch with [@Blodrobbsen](https://github.com/Blodrobbsen)
on GitHub, or open an issue on this repository.

All dependencies are the Python standard library (PSF license), so nothing in
the dependency chain restricts commercial use. The IEEE OUI database is free
to use.

---

## Legal and ethical use

Only scan networks you own or are a guest on. Scanning other people's
networks without consent is legally problematic in most jurisdictions and
violates the terms of service of virtually every hotel and rental.

If you find a camera: leave it untouched, photograph it where it stands, and
contact the police. Covert filming in private spaces is a criminal offence in
most jurisdictions — in Norway, under the Penal Code sections 266 and 298.

**No warranty.** This tool detects a specific category of camera — those
reachable over the network you are on. It cannot prove a room is clean. If
you resell or redistribute it, be equally clear about that in your own
marketing. A tool that creates false confidence is worse than no tool at all.
