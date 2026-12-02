@echo off
title Scan Suite+ - starting
echo ==================================================================
echo   SCAN SUITE+   web / APK / source-code scanner
echo ==================================================================
echo.
echo   AUTHORIZED TARGETS ONLY.
echo   A web sweep is refused (HTTP 403) unless the authorization
echo   confirmation is sent with the request. The UI has that checkbox;
echo   the API needs "authorized": true.
echo.
echo   Starting the server - the UI opens in your browser shortly.
echo   Leave this window open while you scan; close it to stop.
echo ==================================================================
echo.
cd /d "%~dp0"
start "" "%~dp0Scan-Suite-Plus.exe"
timeout /t 4 /nobreak >nul
start "" http://127.0.0.1:5000
echo   UI:            http://127.0.0.1:5000
echo   Self-test:     http://127.0.0.1:5000/api/selftest
echo   Screenshots:   %~dp0Screenshots
echo   H1 case files: %~dp0Screenshots\hackerone   (ONE case per finding)
echo.
pause
