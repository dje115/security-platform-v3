#!/bin/bash

echo "========================================"
echo "Security Platform - WSL2 Setup"
echo "========================================"
echo

# Check if running in WSL2
if [[ ! -f /proc/version ]] || ! grep -q Microsoft /proc/version; then
    echo "ERROR: This script must be run in WSL2"
    echo "Please run this from WSL2 Ubuntu terminal"
    exit 1
fi

echo "Step 1: Updating system packages..."
sudo apt update && sudo apt upgrade -y

echo
echo "Step 2: Installing Docker and Docker Compose..."
# Install Docker
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh
sudo usermod -aG docker $USER

# Install Docker Compose
sudo curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose

echo
echo "Step 3: Installing additional network tools..."
sudo apt install -y nmap arp-scan nbtscan avahi-utils net-tools iputils-ping

echo
echo "Step 4: Setting up project directory..."
mkdir -p ~/security-platform
cd ~/security-platform

echo
echo "Step 5: Copying project files..."
# Copy from Windows if running from Windows path
if [[ -d "/mnt/c/Users" ]]; then
    echo "Copying files from Windows..."
    cp -r /mnt/c/Users/*/Documents/gpt_security_tool/* ~/security-platform/ 2>/dev/null || echo "Files not found in Windows path, please copy manually"
else
    echo "Please copy the project files to ~/security-platform/"
fi

echo
echo "Step 6: Creating data directories..."
mkdir -p data/scans data/reports

echo
echo "Step 7: Setting up environment variables..."
cat > .env << EOF
# AI Configuration (optional)
OPENAI_API_KEY=
ANTHROPIC_API_KEY=

# Service Configuration
SERVICE_TOKEN=service-token-123
EOF

echo
echo "Step 8: Building and starting services..."
docker-compose -f docker-compose-wsl2.yml up -d --build

echo
echo "========================================"
echo "Setup Complete!"
echo "========================================"
echo
echo "The Security Platform is now running with full network access."
echo
echo "Access the platform at:"
echo "- Frontend: http://localhost:3000"
echo "- API: http://localhost:8000"
echo "- API Docs: http://localhost:8000/docs"
echo
echo "Default login credentials:"
echo "- Username: admin"
echo "- Password: admin123"
echo
echo "To manage the platform:"
echo "- Stop: docker-compose -f docker-compose-wsl2.yml down"
echo "- Start: docker-compose -f docker-compose-wsl2.yml up -d"
echo "- Logs: docker-compose -f docker-compose-wsl2.yml logs -f"
echo
echo "Network scanning will now work properly with WSL2!"
echo

