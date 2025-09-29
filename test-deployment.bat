@echo off
echo Testing Security Platform Deployment...
echo.

REM Test Docker Compose configuration
echo 1. Testing Docker Compose configuration...
docker-compose config >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Docker Compose configuration is invalid.
    pause
    exit /b 1
)
echo ✓ Docker Compose configuration is valid.

REM Test if services can be built
echo.
echo 2. Testing service builds...
docker-compose build --no-cache >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Failed to build services.
    pause
    exit /b 1
)
echo ✓ All services built successfully.

REM Test if services can start
echo.
echo 3. Testing service startup...
docker-compose up -d >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Failed to start services.
    pause
    exit /b 1
)
echo ✓ All services started successfully.

REM Wait for services to be ready
echo.
echo 4. Waiting for services to be ready...
timeout /t 30 /nobreak >nul

REM Test API health
echo.
echo 5. Testing API health...
curl -s http://localhost:8000/health >nul 2>&1
if %errorlevel% neq 0 (
    echo WARNING: API health check failed. Service may still be starting.
) else (
    echo ✓ API is responding.
)

REM Test frontend
echo.
echo 6. Testing frontend...
curl -s http://localhost:3000 >nul 2>&1
if %errorlevel% neq 0 (
    echo WARNING: Frontend health check failed. Service may still be starting.
) else (
    echo ✓ Frontend is responding.
)

echo.
echo ========================================
echo Deployment Test Complete!
echo ========================================
echo.
echo Services Status:
docker-compose ps
echo.
echo To view logs: docker-compose logs -f
echo To stop services: docker-compose down
echo.
echo Press any key to continue...
pause >nul
