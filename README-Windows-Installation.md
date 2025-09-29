# Security Platform - Windows Installation Guide

This guide provides easy installation of the Security Platform on Windows laptops using WSL2 for optimal network scanning capabilities.

## Prerequisites

- Windows 10 version 2004 and higher (Build 19041 and higher) or Windows 11
- Administrator privileges
- Internet connection

## Quick Installation (Automated)

### Option 1: Automated Installation Script

1. **Download the project** to your Windows machine
2. **Right-click** on `install-windows.bat` and select **"Run as administrator"**
3. **Follow the prompts** - the script will:
   - Install WSL2 if not present
   - Install Docker Desktop
   - Set up the Security Platform in WSL2
   - Start all services automatically

### Option 2: Manual Installation

If you prefer manual installation or the automated script doesn't work:

#### Step 1: Install WSL2

```powershell
# Run in PowerShell as Administrator
wsl --install
```

Restart your computer when prompted.

#### Step 2: Install Docker Desktop

1. Download Docker Desktop from: https://www.docker.com/products/docker-desktop/
2. Install Docker Desktop
3. **Important**: Enable WSL2 integration in Docker Desktop settings:
   - Open Docker Desktop
   - Go to Settings → Resources → WSL Integration
   - Enable integration with your Ubuntu distribution

#### Step 3: Set up the Security Platform

1. Open WSL2 Ubuntu terminal
2. Run the setup script:

```bash
# Make the script executable
chmod +x setup-wsl2.sh

# Run the setup
./setup-wsl2.sh
```

## Accessing the Platform

Once installation is complete, access the Security Platform at:

- **Frontend**: http://localhost:3000
- **API**: http://localhost:8000
- **API Documentation**: http://localhost:8000/docs

### Default Login Credentials

- **Username**: admin
- **Password**: admin123

## Managing the Platform

### Start the Platform
```bash
# In WSL2 terminal
cd ~/security-platform
docker-compose -f docker-compose-wsl2.yml up -d
```

### Stop the Platform
```bash
# In WSL2 terminal
cd ~/security-platform
docker-compose -f docker-compose-wsl2.yml down
```

### View Logs
```bash
# In WSL2 terminal
cd ~/security-platform
docker-compose -f docker-compose-wsl2.yml logs -f
```

### Restart Services
```bash
# In WSL2 terminal
cd ~/security-platform
docker-compose -f docker-compose-wsl2.yml restart
```

## Network Scanning Benefits with WSL2

WSL2 provides several advantages for network scanning:

1. **Full Network Access**: Direct access to Windows host network
2. **Native Performance**: Better performance than Docker Desktop on Windows
3. **Real Network Interface**: Can scan actual network interfaces
4. **No Port Mapping Issues**: Direct access to network services

## Troubleshooting

### WSL2 Not Starting
```powershell
# Run in PowerShell as Administrator
wsl --shutdown
wsl --list --verbose
wsl --set-default Ubuntu
```

### Docker Not Working in WSL2
1. Ensure Docker Desktop is running
2. Check WSL2 integration is enabled in Docker Desktop settings
3. Restart WSL2: `wsl --shutdown` then restart

### Network Scanner Not Finding Devices
1. Ensure you're running in WSL2 (not Windows Docker Desktop)
2. Check that the network scanner container has `network_mode: host`
3. Verify network connectivity from WSL2:
   ```bash
   ping 8.8.8.8
   ip route show
   ```

### Port Already in Use
```bash
# Check what's using the port
sudo netstat -tulpn | grep :3000
sudo netstat -tulpn | grep :8000

# Kill the process if needed
sudo kill -9 <PID>
```

## File Locations

- **WSL2 Project Directory**: `~/security-platform/`
- **Windows Access**: `\\wsl$\Ubuntu\home\<username>\security-platform\`
- **Data Storage**: `~/security-platform/data/`
- **Logs**: `~/security-platform/logs/`

## Updating the Platform

```bash
# In WSL2 terminal
cd ~/security-platform
git pull  # If using git
docker-compose -f docker-compose-wsl2.yml down
docker-compose -f docker-compose-wsl2.yml up -d --build
```

## Uninstalling

```bash
# In WSL2 terminal
cd ~/security-platform
docker-compose -f docker-compose-wsl2.yml down
docker system prune -a  # Remove all Docker images
rm -rf ~/security-platform
```

## Support

If you encounter issues:

1. Check the logs: `docker-compose -f docker-compose-wsl2.yml logs`
2. Ensure all prerequisites are met
3. Verify WSL2 and Docker Desktop are properly configured
4. Check Windows firewall settings

## Advanced Configuration

### Custom Network Scanning
The network scanner in WSL2 has full access to the Windows host network. You can:

- Scan any network the Windows host can reach
- Use all network scanning tools (nmap, arp-scan, etc.)
- Access network interfaces directly

### Performance Tuning
For better performance on resource-constrained systems:

```bash
# Limit Docker resources
docker-compose -f docker-compose-wsl2.yml up -d --scale network-scanner=1
```

### Security Considerations
- The platform runs with elevated privileges for network scanning
- Ensure your Windows firewall allows the necessary connections
- Consider running on a dedicated security testing machine

