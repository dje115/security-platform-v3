# Create Installation Package for Security Platform
# This script creates a complete installation package for Windows laptops

param(
    [string]$OutputPath = ".\SecurityPlatform-Installation"
)

function Write-ColorOutput($ForegroundColor) {
    $fc = $host.UI.RawUI.ForegroundColor
    $host.UI.RawUI.ForegroundColor = $ForegroundColor
    if ($args) {
        Write-Output $args
    } else {
        $input | Write-Output
    }
    $host.UI.RawUI.ForegroundColor = $fc
}

Write-ColorOutput Cyan "========================================"
Write-ColorOutput Cyan "Creating Security Platform Installation Package"
Write-ColorOutput Cyan "========================================"
Write-Output ""

# Create output directory
if (Test-Path $OutputPath) {
    Remove-Item $OutputPath -Recurse -Force
}
New-Item -ItemType Directory -Path $OutputPath | Out-Null

Write-ColorOutput Green "Step 1: Copying core files..."

# Copy essential files
$filesToCopy = @(
    "services",
    "database",
    "docker-compose-wsl2.yml",
    "install-windows.bat",
    "setup-wsl2.sh",
    "manage-platform.ps1",
    "quick-start.bat",
    "README-Windows-Installation.md"
)

foreach ($file in $filesToCopy) {
    if (Test-Path $file) {
        if ((Get-Item $file).PSIsContainer) {
            Copy-Item $file -Destination $OutputPath -Recurse
        } else {
            Copy-Item $file -Destination $OutputPath
        }
        Write-ColorOutput Green "  ✓ Copied $file"
    } else {
        Write-ColorOutput Yellow "  ⚠ Skipped $file (not found)"
    }
}

Write-ColorOutput Green "Step 2: Creating installation instructions..."

# Create main installation guide
$installationGuide = @"
# Security Platform - Easy Windows Installation

## Quick Start (Recommended)

1. Run as Administrator: Right-click on install-windows.bat and select "Run as administrator"
2. Follow the prompts - the script will handle everything automatically
3. Access the platform at http://localhost:3000 (admin/admin123)

## Manual Installation

If you prefer manual installation:

1. Install WSL2: Run wsl --install in PowerShell as Administrator
2. Install Docker Desktop: Download from https://www.docker.com/products/docker-desktop/
3. Run setup: Open WSL2 Ubuntu and run ./setup-wsl2.sh

## Managing the Platform

### Quick Commands
- Start: Double-click quick-start.bat
- Stop: wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml down"
- Status: wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml ps"

### PowerShell Management
.\manage-platform.ps1 -Action start
.\manage-platform.ps1 -Action stop
.\manage-platform.ps1 -Action restart
.\manage-platform.ps1 -Action status
.\manage-platform.ps1 -Action logs

## Access Points
- Frontend: http://localhost:3000
- API: http://localhost:8000
- API Docs: http://localhost:8000/docs

## Default Credentials
- Username: admin
- Password: admin123

## Troubleshooting

### WSL2 Issues
wsl --shutdown
wsl --list --verbose
wsl --set-default Ubuntu

### Docker Issues
- Ensure Docker Desktop is running
- Check WSL2 integration is enabled in Docker Desktop settings
- Restart Docker Desktop

### Network Scanning Issues
- Ensure you're using the WSL2 version (docker-compose-wsl2.yml)
- Check that network_mode: host is enabled for network-scanner
- Verify network connectivity from WSL2

## Support
For issues, check the logs:
wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml logs"

## Benefits of WSL2 Installation
- Full network access for scanning
- Native performance
- No Docker Desktop networking limitations
- Easy installation on any Windows laptop
- Automatic updates and management
"@

$installationGuide | Out-File -FilePath "$OutputPath\INSTALLATION-GUIDE.md" -Encoding UTF8

Write-ColorOutput Green "Step 3: Creating data directories..."
New-Item -ItemType Directory -Path "$OutputPath\data\scans" | Out-Null
New-Item -ItemType Directory -Path "$OutputPath\data\reports" | Out-Null

Write-ColorOutput Green "Step 4: Creating environment file..."
$envContent = @"
# AI Configuration (optional)
OPENAI_API_KEY=
ANTHROPIC_API_KEY=

# Service Configuration
SERVICE_TOKEN=service-token-123
"@
$envContent | Out-File -FilePath "$OutputPath\.env" -Encoding UTF8

Write-ColorOutput Green "Step 5: Creating startup scripts..."

# Create a comprehensive startup script
$startupScript = @"
@echo off
echo ========================================
echo Security Platform - WSL2 Startup
echo ========================================
echo.

echo Checking WSL2...
wsl --status >nul 2>&1
if %errorLevel% neq 0 (
    echo ERROR: WSL2 is not installed or not running
    echo Please install WSL2 first: wsl --install
    pause
    exit /b 1
)

echo Checking Docker...
docker --version >nul 2>&1
if %errorLevel% neq 0 (
    echo ERROR: Docker is not installed or not running
    echo Please install Docker Desktop first
    pause
    exit /b 1
)

echo Starting Security Platform...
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
    echo The platform is now running with full network access!
    echo Network scanning will work properly in WSL2.
    echo.
    pause
) else (
    echo.
    echo ERROR: Failed to start platform
    echo Please check the logs and try again
    echo.
    pause
)
"@
$startupScript | Out-File -FilePath "$OutputPath\start-platform.bat" -Encoding ASCII

Write-ColorOutput Green "Step 6: Creating package summary..."

$packageInfo = @"
Security Platform Installation Package
=====================================

Created: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")
Version: 2.0.0
Platform: Windows with WSL2

Contents:
- Complete Security Platform application
- WSL2-optimized Docker configuration
- Automated installation scripts
- Management tools
- Comprehensive documentation

Installation:
1. Run install-windows.bat as Administrator
2. Or follow INSTALLATION-GUIDE.md for manual setup

Features:
- Network scanning with full WSL2 network access
- AI-powered security analysis
- Professional reporting
- Easy deployment on any Windows laptop

Support:
- Check logs: docker-compose -f docker-compose-wsl2.yml logs
- Management: .\manage-platform.ps1 -Action <command>
- Documentation: README-Windows-Installation.md
"@
$packageInfo | Out-File -FilePath "$OutputPath\PACKAGE-INFO.txt" -Encoding UTF8

Write-ColorOutput Green "Step 7: Finalizing package..."

# Create a zip file
$zipPath = "SecurityPlatform-Windows-Installation.zip"
if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
}

Compress-Archive -Path "$OutputPath\*" -DestinationPath $zipPath -Force

Write-ColorOutput Green "========================================"
Write-ColorOutput Green "Installation Package Created Successfully!"
Write-ColorOutput Green "========================================"
Write-Output ""
Write-ColorOutput Yellow "Package Location: $OutputPath"
Write-ColorOutput Yellow "Zip File: $zipPath"
Write-Output ""
Write-ColorOutput Cyan "To install on any Windows laptop:"
Write-Output "1. Copy the package to the target machine"
Write-Output "2. Extract the files"
Write-Output "3. Run install-windows.bat as Administrator"
Write-Output "4. Access at http://localhost:3000"
Write-Output ""
Write-ColorOutput Green "The package includes everything needed for easy deployment!"
