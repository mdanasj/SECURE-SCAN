@echo off
title SecureScan - Application Security Platform
cd /d "%~dp0"
echo Starting SecureScan...
echo Open http://localhost:8080 after the server starts.
echo Login: admin / SecureScan2026!
echo.
call .\mvnw.cmd spring-boot:run
echo.
echo SecureScan stopped.
pause
