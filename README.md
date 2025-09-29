# Security Platform v2.0

A comprehensive security assessment platform designed for network scanning, vulnerability assessment, and security reporting.

## Features

- **Network Scanning**: Professional network discovery and port scanning
- **Vulnerability Assessment**: CVE integration and risk scoring
- **AI-Powered Analysis**: Intelligent security recommendations
- **Professional Reporting**: Executive and technical security reports
- **WSL2 Optimized**: Full network access on Windows laptops

## Quick Start

### Windows Installation (WSL2)

1. **Automated Installation**:
   ```batch
   # Right-click and "Run as administrator"
   install-windows.bat
   ```

2. **Manual Installation**:
   ```powershell
   # Install WSL2
   wsl --install
   
   # Install Docker Desktop with WSL2 integration
   # Then run in WSL2:
   ./setup-wsl2.sh
   ```

3. **Start Platform**:
   ```batch
   quick-start.bat
   ```

### Access Points

- **Frontend**: http://localhost:3000
- **API**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs

### Default Credentials

- **Username**: admin
- **Password**: admin123

## Architecture

### Services

- **security-api**: FastAPI backend with PostgreSQL
- **security-frontend**: React.js frontend
- **network-scanner**: WSL2-optimized network scanning
- **ai-advisor**: AI-powered security analysis
- **report-generator**: Professional report generation
- **cve-intelligence**: CVE data integration

### Network Scanning

Professional scanning workflow:
1. **ARP Scan**: IP↔MAC mapping and vendor information
2. **Nmap Discovery**: Host discovery and hostname resolution
3. **Port Scanning**: Comprehensive service enumeration
4. **CVE Analysis**: Vulnerability assessment and risk scoring
5. **HVT Identification**: High-value target classification

## Development

### Prerequisites

- Windows 10/11 with WSL2
- Docker Desktop with WSL2 integration
- Git for version control

### Setup

```bash
# Clone repository
git clone <repository-url>
cd security-platform

# Start development environment
docker-compose -f docker-compose-wsl2.yml up -d --build
```

### Management

```powershell
# PowerShell Management
.\manage-platform.ps1 -Action start
.\manage-platform.ps1 -Action stop
.\manage-platform.ps1 -Action restart
.\manage-platform.ps1 -Action status
.\manage-platform.ps1 -Action logs
```

## WSL2 Benefits

- **Full Network Access**: Direct access to Windows host network
- **Native Performance**: Better than Docker Desktop on Windows
- **Professional Scanning**: All network tools work properly
- **Easy Deployment**: One-click installation on any Windows laptop

## Documentation

- [Installation Guide](README-Windows-Installation.md)
- [API Documentation](http://localhost:8000/docs)
- [Development Guide](docs/DEVELOPMENT.md)

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## License

This project is licensed under the MIT License.

## Support

For issues and questions:
- Check the logs: `docker-compose -f docker-compose-wsl2.yml logs`
- Review documentation in `/docs`
- Create an issue in the repository