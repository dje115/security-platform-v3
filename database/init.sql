-- Security Platform Database Initialization
-- This script creates the initial database schema and default data

-- Create extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create default admin user (password: admin123)
-- Note: In production, this should be changed immediately
INSERT INTO users (username, email, hashed_password, is_active, is_admin, created_at) 
VALUES (
    'admin', 
    'admin@security-platform.local', 
    '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J/8Kz8KzK', -- admin123
    true, 
    true, 
    NOW()
) ON CONFLICT (username) DO NOTHING;

-- Insert default allowed networks
INSERT INTO allowed_networks (network, description, created_at) VALUES
('127.0.0.1/32', 'Localhost', NOW()),
('192.168.0.0/16', 'Private Class C Networks', NOW()),
('10.0.0.0/8', 'Private Class A Networks', NOW()),
('172.16.0.0/12', 'Private Class B Networks', NOW())
ON CONFLICT (network) DO NOTHING;

-- Insert default allowed domains for testing
INSERT INTO allowed_domains (domain, description, created_at) VALUES
('localhost', 'Local development', NOW()),
('example.com', 'Example domain for testing', NOW()),
('testphp.vulnweb.com', 'Test web application', NOW())
ON CONFLICT (domain) DO NOTHING;

-- Create indexes for better performance
CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan_id ON vulnerabilities(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve_id ON vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_reports_user_id ON reports(user_id);
CREATE INDEX IF NOT EXISTS idx_reports_scan_id ON reports(scan_id);
