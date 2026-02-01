-- database/init.sql
-- Initial schema for lightweight-siem (Task 2)

-- Users table: store admin/analyst credentials (passwords should be hashed)
CREATE TABLE IF NOT EXISTS users (
	id SERIAL PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'analyst',
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
);

-- Logs table: raw and parsed JSONB content (Task 1.2: Advanced Schema)
CREATE TABLE IF NOT EXISTS logs (
  id BIGSERIAL PRIMARY KEY,
  source_ip VARCHAR(50),
  log_type TEXT,
  raw_message TEXT NOT NULL,
  normalized_fields JSONB,
  timestamp TIMESTAMP WITH TIME ZONE DEFAULT now()
);

-- Task 1.2: GIN Index on normalized_fields for fast JSON searching (FR-14)
CREATE INDEX IF NOT EXISTS idx_logs_normalized_fields_gin ON logs USING GIN (normalized_fields);

-- Task 1.2: B-Tree indexes for time range and source IP queries (FR-15)
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs (timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_source_ip ON logs (source_ip);

-- Rules table: correlation/detection rules
CREATE TABLE IF NOT EXISTS rules (
	id SERIAL PRIMARY KEY,
	name TEXT NOT NULL,
	pattern_regex TEXT NOT NULL,
	severity TEXT DEFAULT 'LOW',
	enabled BOOLEAN DEFAULT TRUE,
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
);

-- Alerts table: generated when a rule matches a log
CREATE TABLE IF NOT EXISTS alerts (
	id BIGSERIAL PRIMARY KEY,
	rule_id INTEGER REFERENCES rules(id) ON DELETE SET NULL,
	log_id BIGINT REFERENCES logs(id) ON DELETE SET NULL,
	message TEXT,
	severity TEXT,
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
	status TEXT DEFAULT 'OPEN'
);

-- Simple convenience: ensure the DB user has search_path
SET search_path = public;

-- End of init.sql

-- Task 1.3: Log Sources table for collector health tracking (FR-24)
CREATE TABLE IF NOT EXISTS log_sources (
	id SERIAL PRIMARY KEY,
	source_ip VARCHAR(50) NOT NULL UNIQUE,
	hostname TEXT,
	status TEXT DEFAULT 'ONLINE',
	last_seen TIMESTAMP WITH TIME ZONE DEFAULT now(),
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
);

-- Task 1.3: Investigations table for incident workflow (FR-21)
CREATE TABLE IF NOT EXISTS investigations (
	id BIGSERIAL PRIMARY KEY,
	alert_id BIGINT REFERENCES alerts(id) ON DELETE CASCADE,
	assigned_to TEXT,
	status TEXT DEFAULT 'NEW',
	notes TEXT,
	updated_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
	created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
);

-- Task 1.3: Audit log for compliance (FR-22, Non-Functional Req 5.3)
CREATE TABLE IF NOT EXISTS audit_log (
	id BIGSERIAL PRIMARY KEY,
	user_name TEXT NOT NULL,
	action TEXT NOT NULL,
	timestamp TIMESTAMP WITH TIME ZONE DEFAULT now()
);

-- Task 4.1: Add rule_type column for advanced detection modes
ALTER TABLE rules ADD COLUMN IF NOT EXISTS rule_type VARCHAR(30) DEFAULT 'STATELESS';
ALTER TABLE rules ADD COLUMN IF NOT EXISTS description TEXT;
