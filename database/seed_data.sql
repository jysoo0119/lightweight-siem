-- Seed data for correlation rules
INSERT INTO rules (name, pattern, severity, description, created_at)
VALUES 
  ('Root Login Attempt', 'Failed password for root', 'CRITICAL', 'Detects failed login attempts for root user', NOW()),
  ('Brute Force Detection', 'Failed password for admin', 'HIGH', 'Detects failed login attempts for admin user', NOW()),
  ('Suspicious User Login', 'Failed password for testuser', 'MEDIUM', 'Detects failed login attempts for test accounts', NOW());
