@echo off
TITLE ThreatGuard AI — Launching in Brave Browser
COLOR 0B
cls

echo =====================================================================
echo       OPENING THREATGUARD AI DASHBOARD IN BRAVE BROWSER...
echo =====================================================================
echo.

set "PATH=C:\Users\UCS\AppData\Local\Python\bin;C:\Users\UCS\AppData\Local\Programs\nodejs;%PATH%"
set "BRAVE_PATH=C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
set "HTML_FILE=%~dp0ThreatGuard_Dashboard.html"

:: Check if backend is alive
curl -s http://127.0.0.1:8000/health >nul
if %errorlevel% equ 0 (
    echo [OK] FastAPI backend is active. Opening http://localhost:8000/...
    if exist "%BRAVE_PATH%" (
        start "" "%BRAVE_PATH%" "http://localhost:8000/"
    ) else (
        start "" "http://localhost:8000/"
    )
) else (
    echo [*] Starting FastAPI Backend Engine...
    start "ThreatGuard FastAPI Backend" cmd /k "cd /d %~dp0 && python -m uvicorn backend.main:app --port 8000"
    timeout /t 2 /nobreak >nul
    if exist "%BRAVE_PATH%" (
        start "" "%BRAVE_PATH%" "http://localhost:8000/"
    ) else (
        start "" "http://localhost:8000/"
    )
)

echo.
echo Dashboard successfully launched!
echo.
timeout /t 2 >nul
exit
