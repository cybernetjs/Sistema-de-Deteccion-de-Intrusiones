$OutputPath = Join-Path $PSScriptRoot "..\data\live_input_ipv4.ndjson"
$OutputPath = [System.IO.Path]::GetFullPath($OutputPath)
$OutputDir = Split-Path -Parent $OutputPath

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

Write-Host "Escribiendo eventos reales en: $OutputPath"
Write-Host "Presiona Ctrl+C para detener."

function Test-IsIPv4 {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Address
    )

    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$parsed)) {
        return $false
    }

    return $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
}

while ($true) {
    try {
        $connections = Get-NetTCPConnection -State Established -ErrorAction Stop |
            Where-Object {
                $_.RemoteAddress -and
                $_.LocalAddress -and
                (Test-IsIPv4 -Address $_.RemoteAddress) -and
                (Test-IsIPv4 -Address $_.LocalAddress) -and
                $_.RemoteAddress -ne "127.0.0.1" -and
                $_.LocalAddress -ne "127.0.0.1" -and
                -not $_.RemoteAddress.StartsWith("169.254.") -and
                -not $_.LocalAddress.StartsWith("169.254.")
            }

        if ($connections -and $connections.Count -gt 0) {
            $sample = $connections | Get-Random
            $payload = "WIN_CONN pid=$($sample.OwningProcess) state=$($sample.State)"

            $record = [ordered]@{
                ts = (Get-Date).ToUniversalTime().ToString("o")
                src_ip = $sample.RemoteAddress
                dst_ip = $sample.LocalAddress
                src_port = [int]$sample.RemotePort
                dst_port = [int]$sample.LocalPort
                protocol = "TCP"
                payload = $payload
            }

            $jsonLine = $record | ConvertTo-Json -Compress
            for ($i = 0; $i -lt 6; $i++) {
                try {
                    $fs = [System.IO.File]::Open($OutputPath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
                    try {
                        $writer = New-Object System.IO.StreamWriter($fs, [System.Text.Encoding]::UTF8)
                        $writer.WriteLine($jsonLine)
                        $writer.Flush()
                        break
                    }
                    finally {
                        if ($writer) { $writer.Dispose() }
                        $fs.Dispose()
                    }
                }
                catch {
                    Start-Sleep -Milliseconds 120
                }
            }
        }
    }
    catch {
        Write-Warning "Error capturando conexiones: $($_.Exception.Message)"
    }

    Start-Sleep -Milliseconds 900
}
