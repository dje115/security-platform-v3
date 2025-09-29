@echo off
echo ========================================
echo Security Platform - Windows Installation
echo ========================================
echo.

REM Check if running as administrator
net session >nul 2>&1
if %errorLevel% == 0 (
    echo Running as Administrator - Good!
) else (
    echo ERROR: This script must be run as Administrator
    echo Right-click on install-windows.bat and select "Run as administrator"
    pause
    exit /b 1
)

echo.
echo Step 1: Checking WSL2 installation...
wsl --status >nul 2>&1
if %errorLevel% == 0 (
    echo WSL2 is already installed
) else (
    echo Installing WSL2...
    wsl --install
    echo.
    echo WSL2 installation initiated. Please restart your computer when prompted.
    echo After restart, run this script again.
    pause
    exit /b 0
)

echo.
echo Step 2: Checking Docker Desktop...
docker --version >nul 2>&1
if %errorLevel% == 0 (
    echo Docker Desktop is already installed
) else (
    echo Please install Docker Desktop from: https://www.docker.com/products/docker-desktop/
    echo Make sure to enable WSL2 integration in Docker Desktop settings
    pause
    exit /b 1
)

echo.
echo Step 3: Setting up WSL2 environment...
wsl -d Ubuntu -e bash -c "sudo apt update && sudo apt install -y curl wget git"
if %errorLevel% neq 0 (
    echo Creating Ubuntu distribution in WSL2...
    wsl --install -d Ubuntu
    echo Please complete the Ubuntu setup and run this script again
    pause
    exit /b 0
)

echo.
echo Step 4: Installing Docker Compose in WSL2...
wsl -d Ubuntu -e bash -c "sudo curl -L 'https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)' -o /usr/local/bin/docker-compose && sudo chmod +x /usr/local/bin/docker-compose"

echo.
echo Step 5: Setting up project directory in WSL2...
wsl -d Ubuntu -e bash -c "mkdir -p ~/security-platform && cd ~/security-platform"

echo.
echo Step 6: Copying project files to WSL2...
wsl -d Ubuntu -e bash -c "cp -r /mnt/c/Users/%USERNAME%/Documents/gpt_security_tool/* ~/security-platform/"

echo.
echo Step 7: Starting Security Platform...
wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose up -d"

echo.
echo ========================================
echo Installation Complete!
echo ========================================
echo.
echo The Security Platform is now running in WSL2 with full network access.
echo.
echo Access the platform at:
echo - Frontend: http://localhost:3000
echo - API: http://localhost:8000
echo - API Docs: http://localhost:8000/docs
echo.
echo Default login credentials:
echo - Username: admin
echo - Password: admin123
echo.
echo To stop the platform: wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose down"
echo To start the platform: wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose up -d"
echo.
pause

