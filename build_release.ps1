$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'

$RunningApp = Get-Process -Name 'UnityAutoDumper', 'Il2CppAutoDumper' -ErrorAction SilentlyContinue
if ($RunningApp) {
    $RunningApp | Stop-Process -Force -ErrorAction Stop
    Start-Sleep -Milliseconds 500
}

if (-not (Test-Path -LiteralPath $Python)) {
    & (Join-Path $ProjectRoot 'setup.ps1')
}

& $Python -m PyInstaller --version 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    & $Python -m pip install --disable-pip-version-check pyinstaller==6.15.0
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller installation failed with exit code $LASTEXITCODE" }
}

Push-Location $ProjectRoot
try {
    & npm.cmd run build
    if ($LASTEXITCODE -ne 0) { throw "agent.js compilation failed with exit code $LASTEXITCODE" }

    & $Python -m PyInstaller `
        --noconfirm `
        --clean `
        --onefile `
        --windowed `
        --name UnityAutoDumper `
        --collect-all frida `
        --hidden-import adb_discovery `
        --hidden-import elf_reconstructor `
        --hidden-import il2cpp_artifacts `
        --hidden-import deobfuscate_dump `
        --hidden-import dump_il2cpp `
        --hidden-import ui_theme `
        --add-data "build\agent.js;build" `
        gui.py
    if ($LASTEXITCODE -ne 0) { throw "Executable build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

Write-Host "Executable ready: $ProjectRoot\dist\UnityAutoDumper.exe" -ForegroundColor Green
