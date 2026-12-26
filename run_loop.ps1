$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
Write-Host "Starting V2Ray Sub Scanner (60s loop -> GitHub Gist)..." -ForegroundColor Cyan
python main.py --mode auto --loop --interval 60 --publish gist
