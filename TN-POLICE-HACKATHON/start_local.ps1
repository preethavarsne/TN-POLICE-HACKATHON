# NETRA-HIVE Local Launcher (No Docker Required!)
# Starts:
#   - Test Storefront A (SPA)     -> http://localhost:8081
#   - Test Storefront B (Classic) -> http://localhost:8082
#   - NETRA-HIVE API & Dashboard  -> http://localhost:8000

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "[+] Created .env from .env.example" -ForegroundColor Green
}

# Pick available Python command
$PythonCmd = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } `
             elseif (Get-Command py -ErrorAction SilentlyContinue) { "py" } `
             else { throw "Python 3.10+ is not installed or not in PATH. Install from https://www.python.org/downloads/" }

Set-Location "$Root\backend"

if (-not (Test-Path ".venv")) {
    Write-Host "[+] Creating Python virtual environment (.venv)..." -ForegroundColor Cyan
    & $PythonCmd -m venv .venv
}

$VenvPy = "$Root\backend\.venv\Scripts\python.exe"
Write-Host "[+] Installing lightweight local dependencies..." -ForegroundColor Cyan
& $VenvPy -m pip install --upgrade pip -q
& $VenvPy -m pip install -r requirements-local.txt

Write-Host "[+] Starting Authorized Test Storefront A on http://localhost:8081 ..." -ForegroundColor Yellow
Start-Process -FilePath $VenvPy -ArgumentList "-m http.server 8081 --directory `"$Root\test_sites\store_a_spa`"" -WindowStyle Minimized

Write-Host "[+] Starting Authorized Test Storefront B on http://localhost:8082 ..." -ForegroundColor Yellow
Start-Process -FilePath $VenvPy -ArgumentList "-m http.server 8082 --directory `"$Root\test_sites\store_b_classic`"" -WindowStyle Minimized

Write-Host ""
Write-Host "=====================================================" -ForegroundColor Green
Write-Host "  NETRA-HIVE is starting at http://localhost:8000" -ForegroundColor Green
Write-Host "  Store A (SPA):     http://localhost:8081" -ForegroundColor Green
Write-Host "  Store B (Classic): http://localhost:8082" -ForegroundColor Green
Write-Host "  OpenAPI Docs:      http://localhost:8000/docs" -ForegroundColor Green
Write-Host "=====================================================" -ForegroundColor Green
Write-Host ""

& $VenvPy -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
