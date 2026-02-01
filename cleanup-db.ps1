# Direct database cleanup using PostgreSQL
# This bypasses the API and removes old rules directly

$ErrorActionPreference = "Stop"

Write-Host "`n=========================================" -ForegroundColor Cyan
Write-Host "DATABASE CLEANUP - Removing Old Rules" -ForegroundColor Cyan
Write-Host "=========================================`n" -ForegroundColor Cyan

# Database connection settings (adjust if needed)
$env:PGPASSWORD = "siem_password"
$dbHost = "localhost"
$dbPort = "5432"
$dbName = "siem_db"
$dbUser = "siem_user"

# Check if psql is available
try {
    $psqlVersion = psql --version 2>&1
    Write-Host "✓ PostgreSQL client found: $psqlVersion" -ForegroundColor Green
} catch {
    Write-Host "✗ PostgreSQL client (psql) not found!" -ForegroundColor Red
    Write-Host "Please install PostgreSQL and add it to your PATH" -ForegroundColor Yellow
    Write-Host "Download from: https://www.postgresql.org/download/windows/" -ForegroundColor Yellow
    exit 1
}

Write-Host "`nStep 1: Deleting all alerts..." -ForegroundColor Yellow
$sql1 = "DELETE FROM alerts;"
psql -h $dbHost -p $dbPort -U $dbUser -d $dbName -c $sql1

Write-Host "Step 2: Deleting old rules (ID < 42)..." -ForegroundColor Yellow
$sql2 = "DELETE FROM rules WHERE id < 42;"
psql -h $dbHost -p $dbPort -U $dbUser -d $dbName -c $sql2

Write-Host "`nStep 3: Verifying cleanup..." -ForegroundColor Cyan
$sql3 = @"
SELECT 
    COUNT(*) as total_rules,
    COUNT(*) FILTER (WHERE enabled = true) as enabled_rules,
    COUNT(*) FILTER (WHERE enabled = false) as disabled_rules
FROM rules;
"@
psql -h $dbHost -p $dbPort -U $dbUser -d $dbName -c $sql3

Write-Host "`nStep 4: Severity breakdown..." -ForegroundColor Cyan
$sql4 = @"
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
"@
psql -h $dbHost -p $dbPort -U $dbUser -d $dbName -c $sql4

Write-Host "`n✓ Database cleanup complete!" -ForegroundColor Green
Write-Host "You now have 20 production-grade detection rules (IDs 42-61)" -ForegroundColor Green
