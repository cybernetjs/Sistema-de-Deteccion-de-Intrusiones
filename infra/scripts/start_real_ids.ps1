$ErrorActionPreference = "Stop"

function Get-PrimaryIPv4 {
    $ip = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.IPAddress -ne "127.0.0.1" -and
            $_.IPAddress -notlike "169.254.*" -and
            $_.PrefixOrigin -ne "WellKnown"
        } |
        Select-Object -First 1 -ExpandProperty IPAddress

    if (-not $ip) { return "127.0.0.1" }
    return $ip
}

$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
Set-Location $root

$sensorIp = Get-PrimaryIPv4
"SENSOR_IP=$sensorIp" | Set-Content -Path (Join-Path $root ".env") -Encoding UTF8

Write-Host "SENSOR_IP configurada en .env: $sensorIp"
$captureScript = Join-Path $root "infra\scripts\windows_live_capture.ps1"
Start-Process -FilePath "powershell" -ArgumentList @("-ExecutionPolicy", "Bypass", "-File", $captureScript)

Write-Host "Levantando stack Docker..."
docker compose up -d --build
Write-Host "Listo. Dashboard: http://localhost:3000"
