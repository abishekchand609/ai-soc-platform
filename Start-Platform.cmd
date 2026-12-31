@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    py -3.12 -m venv ".venv"
    if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -c "import sklearn, streamlit; from scipy import __version__; assert __version__ == '1.15.3'" >nul 2>&1
if errorlevel 1 (
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 goto failed
)
if not defined SOC_DB if not exist "run\recorded-study\cases.sqlite3" (
    echo Recorded study database is missing. Follow the recorded-study steps in README.md.
    goto failed
)
".venv\Scripts\python.exe" -m streamlit run dashboard.py
if errorlevel 1 goto failed
exit /b 0

:failed
echo Setup or launch failed. See the message above.
pause
exit /b 1

