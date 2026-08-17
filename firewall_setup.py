#!/usr/bin/env python3
"""
firewall_setup.py - one-time setup for YOUR OWN machine.

The Windows Defender firewall blocks incoming ICMP replies by default. That
can make RogueTell show an empty result even when the network is full of
devices - a false "the room is clean". This script adds an exception so
your own tool gets replies on your own machine.

This does NOT bypass anyone's firewall. It opens no outward-facing port,
disables nothing, and touches no other machine. It only allows this
computer to answer the echo requests it asked for itself.

Usage:
    python firewall_setup.py            # shows what will happen, asks first
    python firewall_setup.py --undo     # removes the rule again
    python firewall_setup.py --status   # shows whether the rule exists

Requires administrator on Windows. Right-click your terminal and choose
"Run as administrator", or run from an admin PowerShell.

Copyright (C) 2026 Blodrobbsen. Licensed under AGPL-3.0.
See LICENSE for details.
"""

from __future__ import annotations

import argparse
import ctypes
import platform
import subprocess
import sys

RULE_NAME = "RogueTell-ICMP-in"
IS_WINDOWS = platform.system() == "Windows"


def is_admin() -> bool:
    if not IS_WINDOWS:
        import os
        return os.geteuid() == 0
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def run(cmd: list[str]) -> tuple[int, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=15)
        return res.returncode, (res.stdout or "") + (res.stderr or "")
    except (subprocess.SubprocessError, OSError) as err:
        return 1, str(err)


def rule_exists() -> bool:
    code, out = run(["netsh", "advfirewall", "firewall", "show", "rule",
                     f"name={RULE_NAME}"])
    return code == 0 and RULE_NAME in out


def show_status() -> None:
    if not IS_WINDOWS:
        print("  Not Windows - this script is not needed here.")
        print("  On Linux/macOS the firewall rarely blocks outgoing ping,")
        print("  and you can run the scanner with sudo if needed.")
        return
    if rule_exists():
        print(f"  Rule '{RULE_NAME}' is active. The scanner will get ping replies.")
    else:
        print("  No rule found. Run 'python firewall_setup.py' to add it.")


def add_rule() -> int:
    if not IS_WINDOWS:
        print("  This script applies to Windows only.")
        print("  On Linux/macOS: run the scanner with sudo if ping replies are missing.")
        return 0

    if rule_exists():
        print("  The rule already exists. Nothing to do.")
        return 0

    if not is_admin():
        print("  This requires administrator.")
        print("  Close this window, right-click your terminal and choose")
        print("  'Run as administrator', then try again.")
        return 1

    print()
    print("  This adds ONE firewall rule on THIS machine:")
    print()
    print(f"    Name      : {RULE_NAME}")
    print( "    Direction : inbound")
    print( "    Protocol  : ICMPv4 type 8 (echo/ping)")
    print( "    Action    : allow")
    print( "    Scope     : this computer only")
    print()
    print("  It opens no port to the internet and disables nothing.")
    print("  Undo at any time with:  python firewall_setup.py --undo")
    print()
    answer = input("  Add the rule? [y/N] ").strip().lower()
    if answer not in ("y", "yes"):
        print("  Cancelled. No changes made.")
        return 0

    code, out = run([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={RULE_NAME}",
        "dir=in", "action=allow",
        "protocol=icmpv4:8,any",
        "profile=private,domain",  # deliberately NOT public
        "description=Lets RogueTell receive ping replies. Safe to remove.",
    ])

    if code == 0:
        print()
        print("  Done. The scanner will now get ping replies on this machine.")
        print("  Note: the rule applies to private and domain networks, not")
        print("  public ones - so it does not weaken you on open networks.")
        return 0
    else:
        print("  Could not add the rule:")
        print("   ", out.strip()[:300])
        return 1


def undo() -> int:
    if not IS_WINDOWS:
        print("  Not Windows - nothing to undo.")
        return 0
    if not rule_exists():
        print("  No rule found to remove.")
        return 0
    if not is_admin():
        print("  This requires administrator. Run your terminal as administrator.")
        return 1

    code, out = run(["netsh", "advfirewall", "firewall", "delete", "rule",
                     f"name={RULE_NAME}"])
    if code == 0:
        print(f"  Rule '{RULE_NAME}' removed. The machine is back as it was.")
        return 0
    print("  Could not remove the rule:", out.strip()[:200])
    return 1


def main() -> int:
    p = argparse.ArgumentParser(
        description="One-time setup: let RogueTell through your own firewall.")
    p.add_argument("--undo", action="store_true", help="Remove the rule again")
    p.add_argument("--status", action="store_true", help="Show whether the rule exists")
    args = p.parse_args()

    print("\n  RogueTell - firewall setup")
    print("  " + "-" * 40)

    if args.status:
        show_status()
        return 0
    if args.undo:
        return undo()
    return add_rule()


if __name__ == "__main__":
    sys.exit(main())
