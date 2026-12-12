@echo off
setlocal
set "ROOT=%~dp0"
if exist "%ROOT%.venv\Scripts\pythonw.exe" (
  start "" "%ROOT%.venv\Scripts\pythonw.exe" "%ROOT%gui.py"
) else (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%setup.ps1"
  start "" "%ROOT%.venv\Scripts\pythonw.exe" "%ROOT%gui.py"
)
