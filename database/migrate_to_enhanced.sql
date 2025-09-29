-- Migration script to upgrade existing database to enhanced schema
-- This script adds the new tables while preserving existing data

-- First, backup existing data
CREATE TABLE IF NOT EXISTS scan_sessions_backup AS SELECT * FROM scan_sessions;
CREATE TABLE IF NOT EXISTS discovered_devices_backup AS SELECT * FROM discovered_devices;
CREATE TABLE IF NOT EXISTS vulnerabilities_backup AS SELECT * FROM vulnerabilities;

-- Add new columns to existing tables
ALTER TABLE scan_sessions ADD COLUMN IF NOT EXISTS scan_config JSONB;
ALTER TABLE scan_sessions ADD COLUMN IF NOT EXISTS scan_summary JSONB;
ALTER TABLE scan_sessions ADD COLUMN IF NOT EXISTS created_by INTEGER REFERENCES users(id);

-- Add new columns to discovered_devices
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS mac_address VARCHAR(17);
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS vendor VARCHAR(255);
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS ping_time DECIMAL(8,3);
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS device_type VARCHAR(100) DEFAULT 'unknown';
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS os_family VARCHAR(100) DEFAULT 'unknown';
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS os_version VARCHAR(255);
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS is_hvt BOOLEAN DEFAULT FALSE;
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS hvt_reason TEXT;
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
ALTER TABLE discovered_devices ADD COLUMN IF NOT EXISTS status VARCHAR(20) DEFAULT 'alive';

-- Add new columns to vulnerabilities
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS cve_id VARCHAR(20);
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS cvss_score DECIMAL(3,1);
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS cvss_vector VARCHAR(100);
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS exploitability VARCHAR(20) DEFAULT 'unknown';
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS verified_at TIMESTAMP;
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS false_positive BOOLEAN DEFAULT FALSE;
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS remediation_status VARCHAR(20) DEFAULT 'open';
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS remediation_notes TEXT;

-- Create new tables from enhanced schema
-- (Copy the table creation statements from enhanced_schema.sql here)

-- Create indexes for performance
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

-- Create views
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

-- Update existing data with default values
UPDATE discovered_devices SET 
    device_type = 'unknown',
    os_family = 'unknown',
    status = 'alive',
    first_seen = COALESCE(first_seen, CURRENT_TIMESTAMP),
    last_seen = COALESCE(last_seen, CURRENT_TIMESTAMP)
WHERE device_type IS NULL;

-- Update scan_sessions with calculated values
UPDATE scan_sessions SET 
    total_devices = (
        SELECT COUNT(*) FROM discovered_devices dd 
        WHERE dd.scan_session_id = scan_sessions.id
    ),
    total_vulnerabilities = (
        SELECT COUNT(*) FROM vulnerabilities v 
        WHERE v.scan_session_id = scan_sessions.id
    )
WHERE total_devices = 0 OR total_vulnerabilities = 0;

COMMIT;

