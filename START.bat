@echo off
setlocal
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (echo Run INSTALL.bat first.& pause & exit /b 1)
start "BugHunter demo target" cmd /k "cd /d "%~dp0demo" ^& py -3 -m http.server 8765 --bind 127.0.0.1"
set BUGHUNTER_DEMO_MODE=1
.venv\Scripts\python.exe -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
