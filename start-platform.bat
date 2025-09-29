@echo off
echo Starting Security Platform v2.0...
echo.

REM Check if Docker is running
docker version >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Docker is not running. Please start Docker Desktop and try again.
    pause
    exit /b 1
)

REM Check if docker-compose is available
docker-compose version >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: docker-compose is not available. Please install Docker Compose.
    pause
    exit /b 1
)

echo Docker is running. Starting services...
echo.

REM Create .env file if it doesn't exist
if not exist .env (
    echo Creating .env file from template...
    copy env.example .env
    echo.
    echo IMPORTANT: Please edit .env file to add your API keys (optional)
    echo - OPENAI_API_KEY for AI-powered analysis
    echo - ANTHROPIC_API_KEY for AI-powered analysis
    echo - NVD_API_KEY for CVE intelligence
    echo.
)

REM Start the platform
echo Starting Security Platform services...
docker-compose up -d

if %errorlevel% neq 0 (
    echo ERROR: Failed to start services. Check the logs above.
    pause
    exit /b 1
)

echo.
echo ========================================
echo Security Platform v2.0 Started Successfully!
echo ========================================
echo.
echo Services:
echo - Web Interface: http://localhost:3000
echo - API Documentation: http://localhost:8000/docs
echo - Database: localhost:5432
echo.
echo Default Login:
echo - Username: admin
echo - Password: admin123
echo.
echo To view logs: docker-compose logs -f
echo To stop: docker-compose down
echo.
echo Press any key to continue...
pause >nul
