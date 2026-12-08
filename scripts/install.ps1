# TarPit.pro Windows Installer
# Usage, in PowerShell run as Administrator:
#   [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm https://get.tarpit.pro/install.ps1 | iex
#
# WHAT IT INSTALLS
#
# This script installs the official, signed release build published at
# https://releases.tarpit.pro. It does not build anything. If you built the
# agent from source, do not use this script: copy your tarpit-pro.exe to
# where you want it and run `.\tarpit-pro.exe install` from an Administrator
# PowerShell, which copies it to %ProgramFiles%\TarPit.pro and registers the
# same Windows service. A source build carries no release signature, and the
# verification step below would reject it.
#
# HOW IT WORKS
#
#  1. Check privileges. The agent runs as a Windows service and keeps its
#     configuration and credentials in %ProgramData%\tarpit-pro; creating
#     either needs an elevated (Administrator) shell.
#
#  2. Detect the architecture (x64 or ARM64) and pick the matching release
#     file, tarpit-pro-windows-amd64.exe or tarpit-pro-windows-arm64.exe.
#
#  3. Download it over HTTPS (TLS 1.2 forced on, since older Windows
#     PowerShell defaults to TLS 1.0) to a uniquely named temporary file.
#
#  4. Verify before the file is ever executed: its SHA-256 must match the
#     published <file>.sha256, which must name this exact file. Only then is
#     the binary run as `tarpit-pro.exe verify`, which checks the signature
#     embedded in the binary against the certificate authority key compiled
#     into it; any non-zero exit, including "not signed", aborts the install.
#     Unlike install.sh, this script does not check the detached signature
#     over the checksum file.
#
#  5. Install to %ProgramFiles%\TarPit.pro\tarpit-pro.exe, moving any
#     existing binary aside first (see the comment at that step).
#
#  6. Print the next steps. This script neither registers nor installs the
#     service itself; it leaves the shell in the install directory and asks
#     the operator to run `.\tarpit-pro.exe init --code <code>` (exchange the
#     registration code for this server's credentials) and then
#     `.\tarpit-pro.exe install` (register the auto-start service with
#     restart on failure). If the service already exists it asks for
#     `.\tarpit-pro.exe service restart` instead, so the new binary is used.
#
# Linux and macOS are installed by install.sh.

# A script block, so a refusal can `return` without closing the window that
# `irm | iex` runs in.
& {
    $ErrorActionPreference = "Stop"
    # The progress bar slows Invoke-WebRequest on Windows PowerShell to a crawl.
    $ProgressPreference = "SilentlyContinue"

    Write-Host "TarPit.pro Agent Installer" -ForegroundColor Cyan
    Write-Host ""

    # The agent runs as a Windows service and keeps its credentials in
    # %ProgramData%, both of which need an elevated shell.
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host "Please run PowerShell as Administrator (right-click PowerShell, 'Run as administrator') and try again." -ForegroundColor Red
        return
    }

    # A 32-bit PowerShell on 64-bit Windows reports x86 here and the real
    # architecture in PROCESSOR_ARCHITEW6432.
    $cpuArch = $env:PROCESSOR_ARCHITEW6432
    if (-not $cpuArch) { $cpuArch = $env:PROCESSOR_ARCHITECTURE }
    switch ($cpuArch) {
        "AMD64" { $arch = "x64";   $fileName = "tarpit-pro-windows-amd64.exe" }
        "ARM64" { $arch = "ARM64"; $fileName = "tarpit-pro-windows-arm64.exe" }
        default {
            Write-Host "TarPit.pro runs on 64-bit Windows (x64 or ARM64). This machine reports '$cpuArch', which is not supported." -ForegroundColor Red
            return
        }
    }
    $url = "https://releases.tarpit.pro/$fileName"

    Write-Host "Detected: Windows $arch" -ForegroundColor Gray
    Write-Host "Downloading agent..." -ForegroundColor Gray

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $installDir = Join-Path $env:ProgramFiles "TarPit.pro"
    $target = Join-Path $installDir "tarpit-pro.exe"
    $tmpFile = Join-Path ([IO.Path]::GetTempPath()) ("tarpit-pro-" + [Guid]::NewGuid().ToString() + ".exe")
    try {
        # -UseBasicParsing avoids a dependency on the Internet Explorer engine,
        # which is absent on Server Core and not yet initialised for new users.
        Invoke-WebRequest -Uri $url -OutFile $tmpFile -UseBasicParsing

        # Same check as install.sh: the published SHA-256 must name this file
        # and match it before the download is ever executed.
        $sumLine = (Invoke-WebRequest -Uri "$url.sha256" -UseBasicParsing).Content
        # The server may send the checksum with a binary content type, in
        # which case Content is a byte array rather than a string.
        if ($sumLine -is [byte[]]) { $sumLine = [Text.Encoding]::ASCII.GetString($sumLine) }
        $parts = $sumLine.Trim() -split '\s+'
        if ($parts.Count -ne 2 -or $parts[1] -ne $fileName) {
            throw "Checksum file for $fileName is malformed; refusing to install"
        }
        $actual = (Get-FileHash -Algorithm SHA256 -Path $tmpFile).Hash.ToLowerInvariant()
        if ($actual -ne $parts[0].ToLowerInvariant()) {
            throw "Checksum mismatch for $fileName; refusing to install"
        }
        Write-Host "Checksum verified" -ForegroundColor Green

        # Runs the downloaded binary for the first time, and only after the
        # checksum matched. Exit 0 means a valid signature, 1 a tampered
        # binary, 2 an unsigned one; anything but 0 is refused.
        & $tmpFile verify | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Binary signature verification failed (exit $LASTEXITCODE); refusing to install"
        }
        Write-Host "Binary signature verified" -ForegroundColor Green

        New-Item -ItemType Directory -Force -Path $installDir | Out-Null
        if (Test-Path $target) {
            # A running service holds its exe open; Windows lets it be renamed, not replaced.
            $old = "$target.old"
            if (Test-Path $old) { Remove-Item -Force $old -ErrorAction SilentlyContinue }
            Move-Item -Force -Path $target -Destination $old
        }
        Move-Item -Force -Path $tmpFile -Destination $target
    } finally {
        # Also runs after a refusal, so a rejected download is not left behind.
        if (Test-Path $tmpFile) { Remove-Item -Force $tmpFile }
    }

    # The dashboard's next commands use .\tarpit-pro.exe
    Set-Location $installDir

    Write-Host ""
    Write-Host "Installed to $target" -ForegroundColor Green
    Write-Host ""
    if (Get-Service -Name "tarpit-pro" -ErrorAction SilentlyContinue) {
        Write-Host "The TarPit.pro service is already installed. Restart it to run this version:" -ForegroundColor Yellow
        Write-Host "  .\tarpit-pro.exe service restart"
    } else {
        Write-Host "Next steps (in this Administrator PowerShell):" -ForegroundColor Yellow
        Write-Host "  1. .\tarpit-pro.exe init --code YOUR-CODE-HERE"
        Write-Host "     or, standalone with no account (your management IPs, comma separated):"
        Write-Host "     .\tarpit-pro.exe init --local --whitelist 203.0.113.7"
        Write-Host "  2. .\tarpit-pro.exe install"
        Write-Host ""
        Write-Host "install registers the TarPit.pro Windows service: it starts at boot and restarts on failure." -ForegroundColor Gray
    }
    Write-Host ""
}
