# One-time setup on Windows (PowerShell):  .\setup.ps1
$ErrorActionPreference = "Stop"
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env; Write-Host "Created .env - fill in ANTHROPIC_API_KEY" }
.\.venv\Scripts\python.exe scripts\seed.py
Write-Host "Setup complete. Next: .\run_api.ps1 (terminal 1) and .\run_ui.ps1 (terminal 2)"
