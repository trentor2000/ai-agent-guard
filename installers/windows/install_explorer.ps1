#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptDir "..\..")
$InstallDir = Join-Path $env:LOCALAPPDATA "ai-agent-guard"
$SrcPackage = Join-Path $RepoRoot "src\ai_agent_guard"
$DestPackage = Join-Path $InstallDir "ai_agent_guard"
$LauncherCmd = Join-Path $InstallDir "ai-agent-guard.cmd"

if (-not (Get-Command python -ErrorAction SilentlyContinue) -and -not (Get-Command py -ErrorAction SilentlyContinue)) {
    throw "No se encontró Python en PATH. Instala Python 3.9+ antes de continuar."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
if (Test-Path $DestPackage) {
    Remove-Item -Recurse -Force $DestPackage
}
Copy-Item -Recurse -Force $SrcPackage $DestPackage

$CmdContent = @"
@echo off
setlocal
set "PYTHONPATH=%LOCALAPPDATA%\ai-agent-guard;%PYTHONPATH%"
where py >nul 2>nul
if %ERRORLEVEL%==0 (
  py -3 -m ai_agent_guard.cli %*
) else (
  python -m ai_agent_guard.cli %*
)
set "EXIT_CODE=%ERRORLEVEL%"
exit /b %EXIT_CODE%
"@
Set-Content -Path $LauncherCmd -Value $CmdContent -Encoding ASCII

$ContextCmd = "cmd.exe /k `"`"$LauncherCmd`" audit-artifact `"%1`"`""
$FileKey = "HKCU:\Software\Classes\*\shell\AIAgentGuard"
$DirKey = "HKCU:\Software\Classes\Directory\shell\AIAgentGuard"

foreach ($Key in @($FileKey, $DirKey)) {
    New-Item -Path "$Key\command" -Force | Out-Null
    Set-ItemProperty -Path $Key -Name "(Default)" -Value "Auditar con ai-agent-guard"
    Set-ItemProperty -Path "$Key\command" -Name "(Default)" -Value $ContextCmd
}

Write-Host "[OK] ai-agent-guard instalado en: $InstallDir"
Write-Host "[OK] Menú contextual registrado en HKCU (sin permisos de administrador)."
