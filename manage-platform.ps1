# Security Platform Management Script for Windows
# This script provides easy management of the Security Platform running in WSL2

param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("start", "stop", "restart", "status", "logs", "update", "install")]
    [string]$Action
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

function Show-Header {
    Write-ColorOutput Cyan "========================================"
    Write-ColorOutput Cyan "Security Platform Management"
    Write-ColorOutput Cyan "========================================"
    Write-Output ""
}

function Test-WSL2 {
    try {
        $wslStatus = wsl --status 2>$null
        if ($LASTEXITCODE -eq 0) {
            return $true
        }
    } catch {
        return $false
    }
    return $false
}

function Test-Docker {
    try {
        $dockerVersion = docker --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            return $true
        }
    } catch {
        return $false
    }
    return $false
}

function Start-Platform {
    Write-ColorOutput Green "Starting Security Platform..."
    wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml up -d"
    
    if ($LASTEXITCODE -eq 0) {
        Write-ColorOutput Green "Platform started successfully!"
        Write-Output ""
        Write-ColorOutput Yellow "Access the platform at:"
        Write-Output "  Frontend: http://localhost:3000"
        Write-Output "  API: http://localhost:8000"
        Write-Output "  API Docs: http://localhost:8000/docs"
        Write-Output ""
        Write-ColorOutput Yellow "Default credentials: admin / admin123"
    } else {
        Write-ColorOutput Red "Failed to start platform. Check logs for details."
    }
}

function Stop-Platform {
    Write-ColorOutput Yellow "Stopping Security Platform..."
    wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml down"
    
    if ($LASTEXITCODE -eq 0) {
        Write-ColorOutput Green "Platform stopped successfully!"
    } else {
        Write-ColorOutput Red "Failed to stop platform."
    }
}

function Restart-Platform {
    Write-ColorOutput Yellow "Restarting Security Platform..."
    Stop-Platform
    Start-Sleep -Seconds 3
    Start-Platform
}

function Show-Status {
    Write-ColorOutput Yellow "Checking platform status..."
    wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml ps"
}

function Show-Logs {
    Write-ColorOutput Yellow "Showing platform logs (Press Ctrl+C to exit)..."
    wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml logs -f"
}

function Update-Platform {
    Write-ColorOutput Yellow "Updating Security Platform..."
    wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml down"
    wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml pull"
    wsl -d Ubuntu -e bash -c "cd ~/security-platform && docker-compose -f docker-compose-wsl2.yml up -d --build"
    
    if ($LASTEXITCODE -eq 0) {
        Write-ColorOutput Green "Platform updated successfully!"
    } else {
        Write-ColorOutput Red "Failed to update platform."
    }
}

function Install-Platform {
    Write-ColorOutput Yellow "Installing Security Platform..."
    
    # Check prerequisites
    if (-not (Test-WSL2)) {
        Write-ColorOutput Red "WSL2 is not installed. Please install WSL2 first."
        Write-Output "Run: wsl --install"
        return
    }
    
    if (-not (Test-Docker)) {
        Write-ColorOutput Red "Docker is not installed. Please install Docker Desktop first."
        Write-Output "Download from: https://www.docker.com/products/docker-desktop/"
        return
    }
    
    # Run the setup script
    Write-ColorOutput Yellow "Running setup script in WSL2..."
    wsl -d Ubuntu -e bash -c "chmod +x ~/security-platform/setup-wsl2.sh && ~/security-platform/setup-wsl2.sh"
    
    if ($LASTEXITCODE -eq 0) {
        Write-ColorOutput Green "Platform installed successfully!"
        Write-Output ""
        Write-ColorOutput Yellow "Access the platform at:"
        Write-Output "  Frontend: http://localhost:3000"
        Write-Output "  API: http://localhost:8000"
    } else {
        Write-ColorOutput Red "Failed to install platform. Check the setup script output."
    }
}

# Main execution
Show-Header

switch ($Action) {
    "start" { Start-Platform }
    "stop" { Stop-Platform }
    "restart" { Restart-Platform }
    "status" { Show-Status }
    "logs" { Show-Logs }
    "update" { Update-Platform }
    "install" { Install-Platform }
}

Write-Output ""
Write-ColorOutput Cyan "Usage examples:"
Write-Output "  .\manage-platform.ps1 -Action start"
Write-Output "  .\manage-platform.ps1 -Action stop"
Write-Output "  .\manage-platform.ps1 -Action restart"
Write-Output "  .\manage-platform.ps1 -Action status"
Write-Output "  .\manage-platform.ps1 -Action logs"
Write-Output "  .\manage-platform.ps1 -Action update"
Write-Output "  .\manage-platform.ps1 -Action install"

