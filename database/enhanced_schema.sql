-- Enhanced Security Platform Database Schema
-- Professional vulnerability scanning and penetration testing database

-- Scan Sessions Table
CREATE TABLE IF NOT EXISTS scan_sessions (
    id SERIAL PRIMARY KEY,
    scan_id VARCHAR(50) UNIQUE NOT NULL,
    target VARCHAR(255) NOT NULL,
    scan_type VARCHAR(50) NOT NULL, -- 'network', 'web', 'wordpress', 'blackarch'
    status VARCHAR(20) NOT NULL, -- 'pending', 'running', 'completed', 'failed'
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP,
    completed_at TIMESTAMP,
    total_devices INTEGER DEFAULT 0,
    total_vulnerabilities INTEGER DEFAULT 0,
    risk_score DECIMAL(3,1) DEFAULT 0.0,
    scan_config JSONB,
    scan_summary JSONB,
    created_by INTEGER REFERENCES users(id)
);

-- Discovered Devices Table
CREATE TABLE IF NOT EXISTS discovered_devices (
    id SERIAL PRIMARY KEY,
    scan_session_id INTEGER REFERENCES scan_sessions(id) ON DELETE CASCADE,
    ip_address INET NOT NULL,
    mac_address VARCHAR(17),
    vendor VARCHAR(255),
    hostname VARCHAR(255),
    ping_time DECIMAL(8,3), -- milliseconds
    device_type VARCHAR(100), -- 'server', 'workstation', 'router', 'printer', 'iot', 'unknown'
    os_family VARCHAR(100), -- 'windows', 'linux', 'macos', 'ios', 'android', 'unknown'
    os_version VARCHAR(255),
    is_hvt BOOLEAN DEFAULT FALSE, -- High-Value Target
    hvt_reason TEXT, -- Why this device is considered HVT
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    status VARCHAR(20) DEFAULT 'alive', -- 'alive', 'down', 'unknown'
    UNIQUE(scan_session_id, ip_address)
);

-- Open Ports Table
CREATE TABLE IF NOT EXISTS open_ports (
    id SERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES discovered_devices(id) ON DELETE CASCADE,
    port_number INTEGER NOT NULL,
    protocol VARCHAR(10) NOT NULL, -- 'tcp', 'udp'
    state VARCHAR(20) NOT NULL, -- 'open', 'closed', 'filtered'
    service VARCHAR(100),
    service_version VARCHAR(255),
    product VARCHAR(255),
    cpe VARCHAR(500), -- Common Platform Enumeration
    banner TEXT,
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(device_id, port_number, protocol)
);

-- Vulnerabilities Table
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id SERIAL PRIMARY KEY,
    scan_session_id INTEGER REFERENCES scan_sessions(id) ON DELETE CASCADE,
    device_id INTEGER REFERENCES discovered_devices(id) ON DELETE CASCADE,
    port_id INTEGER REFERENCES open_ports(id) ON DELETE SET NULL,
    vulnerability_id VARCHAR(50) UNIQUE NOT NULL, -- UUID
    cve_id VARCHAR(20), -- CVE-YYYY-NNNNN
    title VARCHAR(500) NOT NULL,
    description TEXT,
    severity VARCHAR(20) NOT NULL, -- 'critical', 'high', 'medium', 'low', 'info'
    cvss_score DECIMAL(3,1),
    cvss_vector VARCHAR(100),
    exploitability VARCHAR(20), -- 'exploitable', 'not_exploitable', 'unknown'
    solution TEXT,
    evidence TEXT,
    url VARCHAR(500),
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    verified_at TIMESTAMP,
    false_positive BOOLEAN DEFAULT FALSE,
    remediation_status VARCHAR(20) DEFAULT 'open', -- 'open', 'in_progress', 'fixed', 'accepted'
    remediation_notes TEXT
);

-- Service Enumerations Table
CREATE TABLE IF NOT EXISTS service_enumerations (
    id SERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES discovered_devices(id) ON DELETE CASCADE,
    port_id INTEGER REFERENCES open_ports(id) ON DELETE CASCADE,
    service_type VARCHAR(50) NOT NULL, -- 'http', 'https', 'ssh', 'smb', 'rdp', 'ftp', 'snmp', 'mysql', 'postgresql'
    enumeration_data JSONB NOT NULL,
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(device_id, port_id, service_type)
);

-- Web Application Details
CREATE TABLE IF NOT EXISTS web_applications (
    id SERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES discovered_devices(id) ON DELETE CASCADE,
    port_id INTEGER REFERENCES open_ports(id) ON DELETE CASCADE,
    url VARCHAR(500) NOT NULL,
    title VARCHAR(255),
    server VARCHAR(255),
    framework VARCHAR(255),
    cms VARCHAR(100), -- 'wordpress', 'drupal', 'joomla', 'custom'
    cms_version VARCHAR(50),
    technologies JSONB, -- Array of detected technologies
    directory_structure JSONB,
    forms JSONB,
    parameters JSONB,
    cookies JSONB,
    headers JSONB,
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Authentication Testing Results
CREATE TABLE IF NOT EXISTS auth_test_results (
    id SERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES discovered_devices(id) ON DELETE CASCADE,
    port_id INTEGER REFERENCES open_ports(id) ON DELETE CASCADE,
    service VARCHAR(50) NOT NULL, -- 'ssh', 'rdp', 'smb', 'ftp', 'http'
    username VARCHAR(255),
    password VARCHAR(255),
    success BOOLEAN NOT NULL,
    response_time DECIMAL(8,3),
    error_message TEXT,
    tested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- SMB/AD Enumeration Results
CREATE TABLE IF NOT EXISTS smb_enumeration (
    id SERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES discovered_devices(id) ON DELETE CASCADE,
    domain VARCHAR(255),
    workgroup VARCHAR(255),
    shares JSONB, -- Array of discovered shares
    users JSONB, -- Array of discovered users
    groups JSONB, -- Array of discovered groups
    policies JSONB, -- Domain policies
    enumeration_data JSONB,
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- SNMP Enumeration Results
CREATE TABLE IF NOT EXISTS snmp_enumeration (
    id SERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES discovered_devices(id) ON DELETE CASCADE,
    community_strings JSONB, -- Array of working community strings
    system_info JSONB,
    interfaces JSONB,
    routing_table JSONB,
    enumeration_data JSONB,
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- TLS/SSL Configuration
CREATE TABLE IF NOT EXISTS tls_configurations (
    id SERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES discovered_devices(id) ON DELETE CASCADE,
    port_id INTEGER REFERENCES open_ports(id) ON DELETE CASCADE,
    hostname VARCHAR(255),
    certificate_info JSONB,
    cipher_suites JSONB,
    tls_versions JSONB,
    vulnerabilities JSONB,
    grade VARCHAR(5), -- 'A+', 'A', 'B', 'C', 'D', 'F'
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Exploit Validation Results
CREATE TABLE IF NOT EXISTS exploit_validations (
    id SERIAL PRIMARY KEY,
    vulnerability_id INTEGER REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    exploit_name VARCHAR(255),
    exploit_path VARCHAR(500),
    success BOOLEAN NOT NULL,
    output TEXT,
    validated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    validated_by VARCHAR(100)
);

-- Lateral Movement Paths
CREATE TABLE IF NOT EXISTS lateral_movement_paths (
    id SERIAL PRIMARY KEY,
    scan_session_id INTEGER REFERENCES scan_sessions(id) ON DELETE CASCADE,
    source_device_id INTEGER REFERENCES discovered_devices(id) ON DELETE CASCADE,
    target_device_id INTEGER REFERENCES discovered_devices(id) ON DELETE CASCADE,
    attack_vector VARCHAR(100), -- 'smb', 'rdp', 'ssh', 'pass_the_hash', 'kerberoasting'
    success_probability DECIMAL(3,2), -- 0.00 to 1.00
    prerequisites TEXT,
    attack_steps JSONB,
    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Evidence and Artifacts
CREATE TABLE IF NOT EXISTS evidence_artifacts (
    id SERIAL PRIMARY KEY,
    scan_session_id INTEGER REFERENCES scan_sessions(id) ON DELETE CASCADE,
    artifact_type VARCHAR(50) NOT NULL, -- 'pcap', 'screenshot', 'log', 'output', 'config'
    file_path VARCHAR(500),
    file_size BIGINT,
    mime_type VARCHAR(100),
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_scan_sessions_scan_id ON scan_sessions(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_sessions_status ON scan_sessions(status);
CREATE INDEX IF NOT EXISTS idx_scan_sessions_created_at ON scan_sessions(created_at);

CREATE INDEX IF NOT EXISTS idx_discovered_devices_scan_session ON discovered_devices(scan_session_id);
CREATE INDEX IF NOT EXISTS idx_discovered_devices_ip ON discovered_devices(ip_address);
CREATE INDEX IF NOT EXISTS idx_discovered_devices_hvt ON discovered_devices(is_hvt);

CREATE INDEX IF NOT EXISTS idx_open_ports_device ON open_ports(device_id);
CREATE INDEX IF NOT EXISTS idx_open_ports_port ON open_ports(port_number);

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan_session ON vulnerabilities(scan_session_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_device ON vulnerabilities(device_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve ON vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity);

CREATE INDEX IF NOT EXISTS idx_service_enum_device ON service_enumerations(device_id);
CREATE INDEX IF NOT EXISTS idx_web_apps_device ON web_applications(device_id);
CREATE INDEX IF NOT EXISTS idx_auth_test_device ON auth_test_results(device_id);
CREATE INDEX IF NOT EXISTS idx_smb_enum_device ON smb_enumeration(device_id);
CREATE INDEX IF NOT EXISTS idx_snmp_enum_device ON snmp_enumeration(device_id);
CREATE INDEX IF NOT EXISTS idx_tls_config_device ON tls_configurations(device_id);

-- Views for common queries
CREATE OR REPLACE VIEW scan_summary AS
SELECT 
    ss.id,
    ss.scan_id,
    ss.target,
    ss.scan_type,
    ss.status,
    ss.created_at,
    ss.completed_at,
    ss.total_devices,
    ss.total_vulnerabilities,
    ss.risk_score,
    COUNT(DISTINCT dd.id) as actual_devices,
    COUNT(DISTINCT v.id) as actual_vulnerabilities,
    COUNT(DISTINCT CASE WHEN dd.is_hvt THEN dd.id END) as hvt_count
FROM scan_sessions ss
LEFT JOIN discovered_devices dd ON ss.id = dd.scan_session_id
LEFT JOIN vulnerabilities v ON ss.id = v.scan_session_id
GROUP BY ss.id, ss.scan_id, ss.target, ss.scan_type, ss.status, 
         ss.created_at, ss.completed_at, ss.total_devices, 
         ss.total_vulnerabilities, ss.risk_score;

CREATE OR REPLACE VIEW device_vulnerability_summary AS
SELECT 
    dd.id as device_id,
    dd.ip_address,
    dd.hostname,
    dd.vendor,
    dd.is_hvt,
    COUNT(v.id) as vulnerability_count,
    COUNT(CASE WHEN v.severity = 'critical' THEN 1 END) as critical_count,
    COUNT(CASE WHEN v.severity = 'high' THEN 1 END) as high_count,
    COUNT(CASE WHEN v.severity = 'medium' THEN 1 END) as medium_count,
    COUNT(CASE WHEN v.severity = 'low' THEN 1 END) as low_count,
    MAX(v.cvss_score) as max_cvss_score
FROM discovered_devices dd
LEFT JOIN vulnerabilities v ON dd.id = v.device_id
GROUP BY dd.id, dd.ip_address, dd.hostname, dd.vendor, dd.is_hvt;

