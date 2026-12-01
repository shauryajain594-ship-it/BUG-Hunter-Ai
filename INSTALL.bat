@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul || (echo Python 3.10+ is required. Install from python.org and enable PATH.& pause & exit /b 1)
py -3 -m venv .venv || (echo Could not create virtual environment.& pause & exit /b 1)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt || (echo Dependency installation failed.& pause & exit /b 1)
python -m playwright install chromium
if errorlevel 1 echo Chromium setup failed. HTTP scanning still works; browser checks will be unavailable.
echo Install complete.
pause
