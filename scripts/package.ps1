param([string]$Version = "0.1.0")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    Write-Host "==> go vet / go test / build"
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
    go test -count=1 ./...
    if ($LASTEXITCODE -ne 0) { throw "go test failed" }
    go build -trimpath -ldflags="-H windowsgui" -o runet.exe ./cmd/app
    if ($LASTEXITCODE -ne 0) { throw "build runet.exe failed" }

    $dist = Join-Path $root "dist"
    New-Item -ItemType Directory -Force $dist | Out-Null

    # ---- 1. Portable ZIP: runet.exe + README.txt + LICENSE.txt
    Write-Host "==> portable zip"
    $stage = Join-Path ([System.IO.Path]::GetTempPath()) ("runet-portable-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force $stage | Out-Null
    Copy-Item (Join-Path $root "runet.exe") (Join-Path $stage "runet.exe")
    Copy-Item (Join-Path $root "LICENSE") (Join-Path $stage "LICENSE.txt")
    Copy-Item (Join-Path $root "packaging\README-portable.txt") (Join-Path $stage "README.txt")
    $zip = Join-Path $dist "RuNET-$Version-portable.zip"
    if (Test-Path $zip) { Remove-Item -Force $zip }
    Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal
    Remove-Item -Recurse -Force $stage

    # ---- 2. Per-user installer: embeds gzip-compressed runet.exe
    Write-Host "==> setup exe"
    $payloadDir = Join-Path $root "installer\payload"
    New-Item -ItemType Directory -Force $payloadDir | Out-Null
    $gzPath = Join-Path $payloadDir "runet.exe.gz"
    $in = [System.IO.File]::OpenRead((Join-Path $root "runet.exe"))
    $out = [System.IO.File]::Create($gzPath)
    $gz = New-Object System.IO.Compression.GZipStream($out, [System.IO.Compression.CompressionLevel]::Optimal)
    $in.CopyTo($gz)
    $gz.Dispose(); $out.Dispose(); $in.Dispose()

    Push-Location (Join-Path $root "installer")
    try {
        go build -trimpath -ldflags="-H windowsgui -s -w -X main.version=$Version" -o (Join-Path $dist "RuNET-$Version-setup.exe") .
        if ($LASTEXITCODE -ne 0) { throw "build installer failed" }
    } finally { Pop-Location }

    Write-Host ""
    Write-Host "Artifacts in dist:"
    Get-ChildItem $dist | Sort-Object Name | ForEach-Object {
        "{0,-32} {1,8:N2} MB" -f $_.Name, ($_.Length / 1MB)
    }
} finally {
    Pop-Location
}
