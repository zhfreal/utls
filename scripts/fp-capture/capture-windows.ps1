param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("360-windows", "360cse-windows")]
    [string]$Target,

    [Parameter(Mandatory = $true)]
    [string]$FpCaptureBin,

    [Parameter(Mandatory = $true)]
    [string]$OutDir
)

$ErrorActionPreference = "Stop"

$SniHost = if ($env:FP_SNI_HOST) { $env:FP_SNI_HOST } else { "fp-capture.example.test" }
$Samples = 5

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("fp-win-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

function Ensure-HostsEntry {
    param([string]$HostName)
    $hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
    $content = Get-Content -Path $hostsPath -ErrorAction SilentlyContinue
    if (-not ($content -match "(?m)\s$([regex]::Escape($HostName))(\s|$)")) {
        Add-Content -Path $hostsPath -Value "`r`n127.0.0.1 $HostName"
    }
}

function Find-360Binary {
    param([string]$ExeName)
    $roots = @(
        "$env:LOCALAPPDATA\360Chrome",
        "$env:LOCALAPPDATA\360ChromeX",
        "$env:LOCALAPPDATA\360se6",
        "$env:APPDATA\360se6",
        "$env:ProgramFiles\360",
        "${env:ProgramFiles(x86)}\360",
        "C:\360se6"
    )
    foreach ($root in $roots) {
        if ($root -and (Test-Path $root)) {
            $found = Get-ChildItem -Path $root -Filter $ExeName -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($found) {
                return $found.FullName
            }
        }
    }
    return $null
}

$serverProc = $null
try {
    Ensure-HostsEntry -HostName $SniHost

    $browser = "360"
    $exeName = "360se.exe"
    $installerUrl = if ($env:FP_360_WIN_URL) { $env:FP_360_WIN_URL } else { "https://sedl.360tpcdn.com/se/360se16.3.1200.64.exe" }
    if ($Target -eq "360cse-windows") {
        $browser = "360cse"
        $exeName = "360chrome.exe"
        $installerUrl = if ($env:FP_360_WIN_URL) { $env:FP_360_WIN_URL } else { "https://sedl.360tpcdn.com/cse/360cse_23.0.1253.0.exe" }
    } else {
        try {
            $html = (Invoke-WebRequest -Uri "https://browser.360.cn/" -UseBasicParsing -TimeoutSec 20).Content
            $matches = [regex]::Matches($html, 'https?://[^"''\s<>]+360se([0-9.]+)\.exe')
            if ($matches.Count -gt 0) {
                $best = $matches | Sort-Object { [version]$_.Groups[1].Value } | Select-Object -Last 1
                if ($best) {
                    $installerUrl = $best.Value -replace '^http://', 'https://'
                }
            }
        } catch {
            Write-Host "[$Target] Falling back to pinned installer URL: $installerUrl"
        }
    }

    $browserBin = Find-360Binary -ExeName $exeName
    if (-not $browserBin) {
        $installerPath = Join-Path $WorkDir "installer.exe"
        Write-Host "[$Target] Downloading $installerUrl"
        Invoke-WebRequest -Uri $installerUrl -OutFile $installerPath -UseBasicParsing -TimeoutSec 240
        Write-Host "[$Target] Running silent install..."
        $instProc = Start-Process -FilePath $installerPath -ArgumentList "--silent-install" -PassThru
        if (-not $instProc.WaitForExit(180000)) {
            Write-Host "[$Target] Installer timed out after 180s; stopping installer process"
            Stop-Process -Id $instProc.Id -Force -ErrorAction SilentlyContinue
        }
        Start-Sleep -Seconds 5
        # Close any auto-launched browser window from installer
        Get-Process -Name ([System.IO.Path]::GetFileNameWithoutExtension($exeName)) -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        $browserBin = Find-360Binary -ExeName $exeName
    }

    if (-not $browserBin -or -not (Test-Path $browserBin)) {
        throw "[$Target] Could not locate $exeName after silent install"
    }

    $verInfo = (Get-Item $browserBin).VersionInfo
    $browserVersion = if ($verInfo.ProductVersion) { $verInfo.ProductVersion.Trim() } elseif ($verInfo.FileVersion) { $verInfo.FileVersion.Trim() } else { "unknown" }
    Write-Host "[$Target] Browser=$browser Bin=$browserBin Version=$browserVersion"

    $readyFile = Join-Path $WorkDir "server.addr"
    $fpArgs = @(
        "capture",
        "-target", $Target,
        "-browser", $browser,
        "-browser-version", $browserVersion,
        "-os", "windows",
        "-arch", "amd64",
        "-listen", "127.0.0.1:0",
        "-ready-file", $readyFile,
        "-expected-sni", $SniHost,
        "-samples", "$Samples",
        "-timeout", "180s",
        "-artifact-dir", $OutDir
    )
    $serverProc = Start-Process -FilePath $FpCaptureBin -ArgumentList $fpArgs -NoNewWindow -PassThru

    $port = ""
    for ($w = 0; $w -lt 150; $w++) {
        if (Test-Path $readyFile) {
            $addr = (Get-Content -Path $readyFile -Raw).Trim()
            if ($addr -match ':(\d+)$') {
                $port = $Matches[1]
                break
            }
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $port) {
        throw "[$Target] fp-capture server failed to become ready"
    }
    Write-Host "[$Target] Capture server listening on port $port"

    for ($i = 1; $i -le 8; $i++) {
        if ($serverProc.HasExited) {
            break
        }
        $profileDir = Join-Path $WorkDir "profile-$i"
        New-Item -ItemType Directory -Force -Path $profileDir | Out-Null
        $url = "https://${SniHost}:${port}/sample-${i}"
        $argsList = @(
            "--user-data-dir=$profileDir",
            "--no-first-run",
            "--no-default-browser-check",
            "--no-proxy-server",
            "--disable-quic",
            "--disable-gpu",
            "--disable-background-networking",
            "--host-resolver-rules=MAP $SniHost 127.0.0.1",
            $url
        )
        if ($i -le 4) {
            $argsList = @("--headless=new", "--dump-dom") + $argsList
        }
        Write-Host "[$Target] Attempt $i -> $url"
        $bProc = Start-Process -FilePath $browserBin -ArgumentList $argsList -PassThru
        for ($s = 0; $s -lt 12; $s++) {
            if ($serverProc.HasExited -or $bProc.HasExited) {
                break
            }
            Start-Sleep -Seconds 1
        }
        if (-not $bProc.HasExited) {
            Stop-Process -Id $bProc.Id -Force -ErrorAction SilentlyContinue
        }
        Get-Process -Name ([System.IO.Path]::GetFileNameWithoutExtension($exeName)) -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }

    $serverProc.WaitForExit()
    if ($serverProc.ExitCode -ne 0) {
        throw "[$Target] fp-capture exited with code $($serverProc.ExitCode)"
    }
    Write-Host "[$Target] Capture succeeded -> $(Join-Path $OutDir 'canonical.json')"
} finally {
    if ($serverProc -and -not $serverProc.HasExited) {
        Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -Path $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}
