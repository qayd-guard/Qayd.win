$ErrorActionPreference = "Stop"

$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
$root = $PSScriptRoot
$dist = Join-Path $root "dist"

New-Item -ItemType Directory -Force -Path $dist | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $dist "extension") | Out-Null

Write-Host "[1/4] Building QaydService.exe (C++20 Native SYSTEM Service)..."
g++ -std=c++20 -O2 -municode -static `
    (Join-Path $root "native\service\main.cpp") `
    -o (Join-Path $dist "QaydService.exe") `
    -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -lwinhttp
if ($LASTEXITCODE -ne 0) { throw "QaydService build failed" }

Write-Host "[2/4] Building QaydGuard.exe (C++20 Dual Watchdog)..."
g++ -std=c++20 -O2 -municode -static `
    (Join-Path $root "native\watchdog\main.cpp") `
    -o (Join-Path $dist "QaydGuard.exe") `
    -ladvapi32 -lwtsapi32 -luserenv
if ($LASTEXITCODE -ne 0) { throw "QaydGuard build failed" }

Write-Host "[3/4] Building QaydAgent.exe (C++20 UIA Monitor)..."
g++ -std=c++20 -O2 -municode -static -mwindows `
    (Join-Path $root "native\agent\main.cpp") `
    -o (Join-Path $dist "QaydAgent.exe") `
    -lole32 -loleaut32 -luuid -lcrypt32 -lbcrypt -luser32
if ($LASTEXITCODE -ne 0) { throw "QaydAgent build failed" }

Write-Host "[4/4] Building QaydUI.exe (.NET 10 WPF Self-Contained Dashboard & Overlay)..."
dotnet publish (Join-Path $root "ui\QaydUI.csproj") -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o (Join-Path $dist "ui_tmp")
if ($LASTEXITCODE -ne 0) { throw "QaydUI build failed" }

Copy-Item -Recurse -Force (Join-Path $dist "ui_tmp\*") $dist
Remove-Item -Recurse -Force (Join-Path $dist "ui_tmp")

Copy-Item -Recurse -Force (Join-Path $root "extension\*") (Join-Path $dist "extension")
Copy-Item -Force (Join-Path $root "installer\Install-Qayd.ps1") $dist
Copy-Item -Force (Join-Path $root "installer\Uninstall-Qayd.ps1") $dist
Copy-Item -Force (Join-Path $root "installer\Install-Qayd.bat") $dist
Copy-Item -Force (Join-Path $root "installer\Uninstall-Qayd.bat") $dist
Copy-Item -Force (Join-Path $root "installer\Update-Qayd.ps1") $dist
Copy-Item -Force (Join-Path $root "installer\Update-Qayd.bat") $dist

Write-Host "[5/5] Building standalone Qayd-Setup.exe..."
$payloadDir = Join-Path $root "build\payload_stage"
$payloadZip = Join-Path $root "build\qayd_payload.zip"
$setupTmp = Join-Path $root "build\setup_tmp"
if (Test-Path $payloadDir) { Remove-Item -Recurse -Force $payloadDir }
if (Test-Path $payloadZip) { Remove-Item -Force $payloadZip }
if (Test-Path $setupTmp) { Remove-Item -Recurse -Force $setupTmp }
New-Item -ItemType Directory -Force -Path $payloadDir | Out-Null

Get-ChildItem -Path $dist | Where-Object {
    $_.Name -ne "Qayd-Setup.exe" -and
    $_.Name -ne "release" -and
    $_.Name -ne "ui_tmp" -and
    $_.Name -notmatch "^ShieldHero" -and
    $_.Extension -notin @(".bat", ".ps1", ".pdb")
} | ForEach-Object {
    Copy-Item -Recurse -Force $_.FullName (Join-Path $payloadDir $_.Name)
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($payloadDir, $payloadZip, [System.IO.Compression.CompressionLevel]::Optimal, $false)

dotnet publish (Join-Path $root "installer-gui\QaydSetup.csproj") -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o $setupTmp
if ($LASTEXITCODE -ne 0) { throw "Qayd-Setup.exe build failed" }

Copy-Item -Force (Join-Path $setupTmp "Qayd-Setup.exe") (Join-Path $root "Qayd-Setup.exe")
Copy-Item -Force (Join-Path $setupTmp "Qayd-Setup.exe") (Join-Path $dist "Qayd-Setup.exe")

Write-Host "Build completed successfully -> $root\Qayd-Setup.exe & $dist"
