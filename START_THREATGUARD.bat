@echo off
TITLE ThreatGuard AI — One-Click Hackathon Full-Stack Launcher
COLOR 0A
cls

echo =====================================================================
echo          SKIT025 — THREATGUARD AI HACKATHON FULL-STACK LAUNCHER
echo =====================================================================
echo  Initializing AI Phishing Detection Engine & Security Dashboard...
echo =====================================================================
echo.

:: Add Python and Node.js to PATH
set "PATH=C:\Users\UCS\AppData\Local\Python\bin;C:\Users\UCS\AppData\Local\Programs\nodejs;C:\Users\UCS\AppData\Local\Python\pythoncore-3.14-64;%PATH%"

echo [1/3] Starting FastAPI Backend Engine (Port 8000)...
start "ThreatGuard FastAPI Backend" cmd /k "cd /d %~dp0 && python -m uvicorn backend.main:app --port 8000 --reload"

echo [2/3] Waiting for backend to initialize...
timeout /t 3 /nobreak >nul

echo [3/3] Opening ThreatGuard Dashboard in Browser...
set "BRAVE_PATH=C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
if exist "%BRAVE_PATH%" (
    start "" "%BRAVE_PATH%" "http://localhost:8000/"
) else (
    start "" "http://localhost:8000/"
)

echo.
echo =====================================================================
echo  SUCCESS! ThreatGuard AI Full-Stack Platform Active.
echo.
echo  - Unified Live Dashboard: http://localhost:8000/
echo  - Telegram Scam Checker:  http://localhost:8000/#telegram-scanner
echo  - SMS Companion Shield:   http://localhost:8000/#sms-companion
echo  - 1930 CyberCrime Draft:  Available directly inside Case Dossiers
echo  - Interactive API Docs:   http://localhost:8000/docs
echo =====================================================================
echo.
pause
