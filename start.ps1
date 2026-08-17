# start.ps1 - first-run setup for RogueTell
#
# Runs the steps in the right order:
#   1. checks that Python is available
#   2. adds a firewall exception on YOUR OWN machine (if needed)
#   3. offers to test against the simulated camera
#   4. runs the real scan
#
# Run it from the folder where the files live:
#     .\start.ps1
#
# Step 2 (firewall) needs administrator. The script will say so if you
# need to restart PowerShell as administrator.
#
# Copyright (C) 2026 Blodrobbsen. Licensed under AGPL-3.0.

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

function Write-Heading($text) {
    Write-Host ""
    Write-Host "  === $text ===" -ForegroundColor Cyan
}

function Find-Python {
    # Try 'py' first (the Windows launcher), then 'python'
    foreach ($candidate in @("py", "python")) {
        try {
            $v = & $candidate --version 2>&1
            if ($LASTEXITCODE -eq 0 -and $v -match "Python 3") {
                return $candidate
            }
        } catch { }
    }
    return $null
}

function Test-Admin {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

# -------------------------------------------------------------------
Write-Host ""
Write-Host "  RogueTell - first-run setup" -ForegroundColor White
Write-Host "  ---------------------------"

# --- Step 1: Python ---
Write-Heading "1 of 4: Checking Python"
$py = Find-Python
if (-not $py) {
    Write-Host "  Python not found." -ForegroundColor Yellow
    Write-Host "  Install it from https://www.python.org/downloads/"
    Write-Host "  Remember to tick 'Add Python to PATH' during installation."
    Write-Host "  Then run .\start.ps1 again."
    Read-Host "`n  Press Enter to exit"
    exit 1
}
Write-Host "  Python found: the '$py' command works." -ForegroundColor Green

# --- Step 2: Firewall ---
Write-Heading "2 of 4: Firewall on your own machine"
$rule = & netsh advfirewall firewall show rule name="RogueTell-ICMP-in" 2>&1
if ($rule -match "RogueTell-ICMP-in") {
    Write-Host "  The firewall exception is already in place." -ForegroundColor Green
}
elseif (Test-Admin) {
    Write-Host "  Adding the firewall exception (you are running as administrator)."
    & $py firewall_setup.py
}
else {
    Write-Host "  The firewall exception is missing, and it needs administrator." -ForegroundColor Yellow
    Write-Host "  This lets your own machine answer pings from the scanner -"
    Write-Host "  without it, the scanner can wrongly show an empty result."
    Write-Host ""
    Write-Host "  How to do it:"
    Write-Host "    1. Close this window"
    Write-Host "    2. Right-click PowerShell and choose 'Run as administrator'"
    Write-Host "    3. Navigate back to this folder and run .\start.ps1 again"
    Write-Host ""
    Write-Host "  Or skip this and run the scan as a normal user"
    Write-Host "  (it works, but may show an empty result if the firewall blocks)."
    $answer = Read-Host "  Continue without the firewall exception? [y/N]"
    if ($answer -notin @("y", "yes")) {
        Write-Host "  Stopped. Start again as administrator."
        Read-Host "  Press Enter to exit"
        exit 0
    }
}

# --- Step 3: Test ---
Write-Heading "3 of 4: Test against a simulated camera (optional)"
Write-Host "  This starts a fake camera and scans for it, so you can see"
Write-Host "  the tool actually finds something before you trust a 'clean' result."
$test = Read-Host "  Run the test now? [Y/n]"
if ($test -notin @("n", "no")) {
    Write-Host "  Starting the simulated camera in its own window ..."
    $tc = Start-Process $py -ArgumentList "testcamera.py" -PassThru
    Start-Sleep -Seconds 3
    Write-Host "  Scanning for it ..." -ForegroundColor White
    & $py roguetell.py --include-self --no-browser
    Write-Host ""
    Write-Host "  Stopping the simulated camera."
    Stop-Process -Id $tc.Id -ErrorAction SilentlyContinue
    Write-Host ""
    Write-Host "  If you saw 'strong indication' above, the scanner works." -ForegroundColor Green
    Read-Host "  Press Enter to continue to the real scan"
}

# --- Step 4: Real scan ---
Write-Heading "4 of 4: Scanning the network you are on"
& $py roguetell.py

Write-Host ""
Write-Host "  Done. The report opened in your browser." -ForegroundColor Green
Write-Host "  Next time you only need:  $py roguetell.py"
Write-Host ""
Read-Host "  Press Enter to exit"
