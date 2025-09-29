#!/bin/bash

echo "Starting Security Platform v2.0..."
echo

# Check if Docker is running
if ! docker version >/dev/null 2>&1; then
    echo "ERROR: Docker is not running. Please start Docker and try again."
    exit 1
fi

# Check if docker-compose is available
if ! docker-compose version >/dev/null 2>&1; then
    echo "ERROR: docker-compose is not available. Please install Docker Compose."
    exit 1
fi

echo "Docker is running. Starting services..."
echo

# Create .env file if it doesn't exist
if [ ! -f .env ]; then
    echo "Creating .env file from template..."
    cp env.example .env
    echo
    echo "IMPORTANT: Please edit .env file to add your API keys (optional)"
    echo "- OPENAI_API_KEY for AI-powered analysis"
    echo "- ANTHROPIC_API_KEY for AI-powered analysis"
    echo "- NVD_API_KEY for CVE intelligence"
    echo
fi

# Start the platform
echo "Starting Security Platform services..."
docker-compose up -d

if [ $? -ne 0 ]; then
    echo "ERROR: Failed to start services. Check the logs above."
    exit 1
fi

echo
echo "========================================"
echo "Security Platform v2.0 Started Successfully!"
echo "========================================"
echo
echo "Services:"
echo "- Web Interface: http://localhost:3000"
echo "- API Documentation: http://localhost:8000/docs"
echo "- Database: localhost:5432"
echo
echo "Default Login:"
echo "- Username: admin"
echo "- Password: admin123"
echo
echo "To view logs: docker-compose logs -f"
echo "To stop: docker-compose down"
echo
