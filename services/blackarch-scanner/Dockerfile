FROM python:3.11-slim

# Install system dependencies and available security tools
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    git \
    nmap \
    masscan \
    hydra \
    john \
    hashcat \
    aircrack-ng \
    tcpdump \
    netcat-openbsd \
    socat \
    dnsutils \
    whois \
    build-essential \
    gcc \
    g++ \
    python3-dev \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Install additional tools from source
RUN git clone https://github.com/sullo/nikto.git /opt/nikto && \
    git clone https://github.com/v0re/dirb.git /opt/dirb && \
    git clone https://github.com/OJ/gobuster.git /opt/gobuster && \
    git clone https://github.com/urbanadventurer/WhatWeb.git /opt/whatweb && \
    git clone https://github.com/wpscanteam/wpscan.git /opt/wpscan && \
    git clone https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap

# Make tools executable and set up paths
RUN find /opt -name "*.pl" -exec chmod +x {} \; && \
    find /opt -name "*.py" -exec chmod +x {} \; && \
    find /opt -name "*.rb" -exec chmod +x {} \; && \
    find /opt -name "gobuster" -exec chmod +x {} \; && \
    find /opt -name "dirb" -exec chmod +x {} \; && \
    find /opt -name "whatweb" -exec chmod +x {} \;

# Set working directory
WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create data directories
RUN mkdir -p /app/data/scans /app/data/reports /app/data/tools

# Note: Metasploit database setup would be done here if available

# Expose port
EXPOSE 8001

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8001/health || exit 1

# Run the application
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8001"]
