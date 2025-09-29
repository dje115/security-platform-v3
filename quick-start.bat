@echo off
echo ========================================
echo Security Platform - Quick Start
echo ========================================
echo.

echo Starting Security Platform in WSL2...
wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml up -d"

if %errorLevel% == 0 (
    echo.
    echo ========================================
    echo Platform Started Successfully!
    echo ========================================
    echo.
    echo Access the platform at:
    echo - Frontend: http://localhost:3000
    echo - API: http://localhost:8000
    echo - API Docs: http://localhost:8000/docs
    echo.
    echo Default login: admin / admin123
    echo.
    echo To stop: wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml down"
    echo.
    pause
) else (
    echo.
    echo ERROR: Failed to start platform
    echo Please check WSL2 and Docker are running
    echo.
    pause
)

