# Complete Database Reset Script
# This will DELETE ALL rules and alerts, then create a fresh production ruleset

$baseUrl = "http://localhost:8080/api/v1"

Write-Host "`n=========================================" -ForegroundColor Cyan
Write-Host "DATABASE RESET - Fresh Production Rules" -ForegroundColor Cyan
Write-Host "=========================================`n" -ForegroundColor Cyan

# Step 1: Check current stats
Write-Host "Step 1: Checking current database state..." -ForegroundColor Yellow
try {
    $stats = Invoke-RestMethod -Uri "$baseUrl/maintenance/stats" -Method GET
    Write-Host "  Current rules: $($stats.totalRules)" -ForegroundColor White
    Write-Host "  Current alerts: $($stats.totalAlerts)" -ForegroundColor White
} catch {
    Write-Host "  Failed to get stats. Is the server running?" -ForegroundColor Red
    exit 1
}

# Step 2: Nuclear reset - delete EVERYTHING
Write-Host "`nStep 2: Deleting ALL rules and alerts..." -ForegroundColor Yellow
try {
    $resetResult = Invoke-RestMethod -Uri "$baseUrl/maintenance/reset-all-rules" -Method DELETE
    Write-Host "  ✓ Deleted $($resetResult.rulesDeleted) rules" -ForegroundColor Green
    Write-Host "  ✓ Deleted $($resetResult.alertsDeleted) alerts" -ForegroundColor Green
} catch {
    Write-Host "  Failed to reset database: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# Step 3: Create fresh production rules
Write-Host "`nStep 3: Creating production-grade detection rules..." -ForegroundColor Yellow

$productionRules = @(
    @{
        name = "Root Login Attempt"
        patternRegex = ".*su root.*|.*sudo su.*|.*login.*root.*"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Detects attempts to login as root user"
        enabled = $true
    },
    @{
        name = "Failed Login Attempts"
        patternRegex = ".*authentication failure.*|.*failed password.*|.*invalid user.*"
        severity = "HIGH"
        ruleType = "SLIDING_WINDOW"
        threshold = 3
        timeWindowMinutes = 5
        description = "Multiple failed login attempts in short time"
        enabled = $true
    },
    @{
        name = "Brute Force Attack"
        patternRegex = ".*(401|403|authentication.*failed|failed.*password|invalid.*user).*"
        severity = "CRITICAL"
        ruleType = "SLIDING_WINDOW"
        threshold = 5
        timeWindowMinutes = 10
        description = "5 or more authentication failures in 10 minutes indicating brute force attack"
        enabled = $true
    },
    @{
        name = "Web Login Brute Force"
        patternRegex = ".*(/login|/auth|/signin|/account/login).*"
        severity = "HIGH"
        ruleType = "SLIDING_WINDOW"
        threshold = 5
        timeWindowMinutes = 10
        description = "5 or more login attempts to web endpoints in 10 minutes"
        enabled = $true
    },
    @{
        name = "SQL Injection Attempt"
        patternRegex = ".*(\bUNION\b|\bSELECT\b.*\bFROM\b|\bDROP\b|\bINSERT\b.*\bINTO\b|--|\b1=1\b).*"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Detects SQL injection patterns in requests"
        enabled = $true
    },
    @{
        name = "Path Traversal Attack"
        patternRegex = ".*(\.\.\/|\.\.\\|%2e%2e).*"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Directory traversal attack attempt"
        enabled = $true
    },
    @{
        name = "Command Injection"
        patternRegex = ".*(\||;|`|\$\(|&&).*(\bcat\b|\bls\b|\bwhoami\b|\bnetstat\b|\bping\b).*"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "OS command injection patterns"
        enabled = $true
    },
    @{
        name = "Shellshock Exploit"
        patternRegex = ".*\(\)\s*\{.*;\s*\}.*"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Shellshock bash vulnerability exploitation"
        enabled = $true
    },
    @{
        name = "XSS Attack Attempt"
        patternRegex = ".*(<script|javascript:|onerror=|onload=|<img.*src=).*"
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "Cross-site scripting attack patterns"
        enabled = $true
    },
    @{
        name = "Port Scanning Detection"
        patternRegex = ".*SYN.*scan.*|.*port.*scan.*|.*nmap.*"
        severity = "HIGH"
        ruleType = "SLIDING_WINDOW"
        threshold = 10
        timeWindowMinutes = 5
        description = "Network port scanning activity"
        enabled = $true
    },
    @{
        name = "DDoS Attack Pattern"
        patternRegex = ".*(GET|POST|PUT|DELETE|HEAD).*"
        severity = "CRITICAL"
        ruleType = "SLIDING_WINDOW"
        threshold = 50
        timeWindowMinutes = 1
        description = "High volume of HTTP requests from single source (50+ req/min)"
        enabled = $true
    },
    @{
        name = "Admin Panel Access"
        patternRegex = ".*(\/admin|\/wp-admin|\/phpmyadmin|\/administrator).*"
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "Access to common admin panel URLs"
        enabled = $true
    },
    @{
        name = "Suspicious HTTP Status Codes"
        patternRegex = ".*(404|500|503).*"
        severity = "MEDIUM"
        ruleType = "SLIDING_WINDOW"
        threshold = 20
        timeWindowMinutes = 5
        description = "High rate of HTTP errors"
        enabled = $true
    },
    @{
        name = "Unusual HTTP Methods"
        patternRegex = ".*(PUT|DELETE|TRACE|CONNECT).*"
        severity = "MEDIUM"
        ruleType = "STATELESS"
        description = "Use of uncommon HTTP methods"
        enabled = $true
    },
    @{
        name = "Malware File Upload"
        patternRegex = ".*\.(exe|bat|cmd|sh|ps1|vbs|jar|dll).*"
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "Upload of potentially malicious file types"
        enabled = $true
    },
    @{
        name = "Privilege Escalation Attempt"
        patternRegex = ".*(\bsudo\b|\belevate\b|\brunas\b|\bsu\b).*"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Attempts to escalate user privileges"
        enabled = $true
    },
    @{
        name = "New Location Login"
        patternRegex = ".*login.*successful.*"
        severity = "MEDIUM"
        ruleType = "GEO"
        description = "Login from unusual geographic location"
        enabled = $true
    },
    @{
        name = "Large Data Transfer"
        patternRegex = ".*transfer.*|.*download.*"
        severity = "MEDIUM"
        ruleType = "SLIDING_WINDOW"
        threshold = 50
        timeWindowMinutes = 10
        description = "Unusually large data transfer volumes"
        enabled = $true
    },
    @{
        name = "File Integrity Violation"
        patternRegex = ".*file.*modified.*|.*unauthorized.*change.*"
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "Critical file modification detected"
        enabled = $true
    },
    @{
        name = "Service Stop/Restart"
        patternRegex = ".*service.*stop.*|.*service.*restart.*|.*daemon.*killed.*"
        severity = "MEDIUM"
        ruleType = "STATELESS"
        description = "System service stopped or restarted"
        enabled = $true
    },
    @{
        name = "Suspicious User Activity"
        patternRegex = ".*new.*user.*created.*|.*user.*deleted.*|.*password.*changed.*"
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "User account modifications"
        enabled = $true
    }
)

$created = 0
$failed = 0

foreach ($rule in $productionRules) {
    try {
        $body = $rule | ConvertTo-Json -Depth 3
        $result = Invoke-RestMethod -Uri "$baseUrl/rules" -Method POST -Body $body -ContentType "application/json"
        Write-Host "  ✓ Created: $($rule.name) (ID: $($result.id))" -ForegroundColor Green
        $created++
    } catch {
        Write-Host "  ✗ Failed: $($rule.name)" -ForegroundColor Red
        $failed++
    }
}

# Step 4: Verify final state
Write-Host "`nStep 4: Verifying final state..." -ForegroundColor Yellow
try {
    $finalStats = Invoke-RestMethod -Uri "$baseUrl/maintenance/stats" -Method GET
    Write-Host "  Total rules in database: $($finalStats.totalRules)" -ForegroundColor White
} catch {
    Write-Host "  Could not verify final state" -ForegroundColor Red
}

# Summary
Write-Host "`n=====================================" -ForegroundColor Cyan
Write-Host "RESET COMPLETE" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "New rules created: $created" -ForegroundColor Green
Write-Host "Failed operations: $failed" -ForegroundColor $(if ($failed -gt 0) { "Red" } else { "Green" })
Write-Host "`n✓ Production ruleset is ready!" -ForegroundColor Green
Write-Host "=====================================`n" -ForegroundColor Cyan
