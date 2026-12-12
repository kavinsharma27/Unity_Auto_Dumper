$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$Python = (Get-Command python.exe -ErrorAction Stop).Source

if (-not (Test-Path -LiteralPath "$ProjectRoot\.venv\Scripts\python.exe")) {
    Write-Host "Creating Python virtual environment (.venv)..." -ForegroundColor Cyan
    & $Python -m venv "$ProjectRoot\.venv"
}

Write-Host "Installing Python dependencies..." -ForegroundColor Cyan
& "$ProjectRoot\.venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r "$ProjectRoot\requirements.txt"
if ($LASTEXITCODE -ne 0) { throw "pip install failed with exit code $LASTEXITCODE" }

Push-Location $ProjectRoot
try {
    Write-Host "Installing Node.js dependencies for Frida agent..." -ForegroundColor Cyan
    & npm.cmd install --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw "npm install failed with exit code $LASTEXITCODE" }

    New-Item -ItemType Directory -Force -Path "$ProjectRoot\build" | Out-Null
    Write-Host "Compiling Frida TypeScript agent (build/agent.js)..." -ForegroundColor Cyan
    & npm.cmd run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

Write-Host 'Unity Auto Dumper setup complete.' -ForegroundColor Green
