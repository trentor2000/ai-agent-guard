#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "ai-agent-guard"
$Keys = @(
    "HKCU:\Software\Classes\*\shell\AIAgentGuard",
    "HKCU:\Software\Classes\Directory\shell\AIAgentGuard"
)

foreach ($Key in $Keys) {
    if (Test-Path $Key) {
        Remove-Item -Path $Key -Recurse -Force
    }
}

if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
}

Write-Host "[OK] ai-agent-guard y sus entradas de menú contextual en HKCU fueron eliminados."
