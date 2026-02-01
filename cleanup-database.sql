-- Direct SQL to clean up rules database
-- Run this in PostgreSQL to delete all old rules

-- Step 1: Delete all alerts (removes foreign key dependencies)
DELETE FROM alerts;

-- Step 2: Delete all old rules (keep only the 20 newest production rules)
-- This will delete rules with ID 1-41, keeping 42-61
DELETE FROM rules WHERE id < 42;

-- Step 3: Verify the cleanup
SELECT 
    COUNT(*) as total_rules,
    COUNT(*) FILTER (WHERE enabled = true) as enabled_rules,
    COUNT(*) FILTER (WHERE enabled = false) as disabled_rules
FROM rules;

-- Step 4: Show breakdown by severity
SELECT 
    severity,
    COUNT(*) as count
FROM rules
GROUP BY severity
ORDER BY 
    CASE severity
        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH' THEN 2
        WHEN 'MEDIUM' THEN 3
        WHEN 'LOW' THEN 4
    END;
