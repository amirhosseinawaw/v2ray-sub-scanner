@echo off
cd /d "%~dp0"
echo Starting V2Ray Sub Scanner (60s loop -> GitHub Gist)...
python main.py --mode auto --loop --interval 60 --publish gist
pause
