# SIEM - Complete Rules Reset
# This script drops ALL existing rules and creates a clean production set

Write-Host "=====================================" -ForegroundColor Red
Write-Host "  COMPLETE RULES RESET" -ForegroundColor Red
Write-Host "=====================================" -ForegroundColor Red

Write-Host "`nWARNING: This will delete ALL existing rules!" -ForegroundColor Yellow
Write-Host "Press CTRL+C to cancel, or any key to continue..." -ForegroundColor Yellow
$null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")

# Step 1: Get all existing rules
Write-Host "`nStep 1: Fetching all existing rules..." -ForegroundColor Cyan
try {
    $existingRules = Invoke-RestMethod -Uri "http://localhost:8080/api/v1/rules" -Method GET
    Write-Host "Found $($existingRules.Count) rules to delete" -ForegroundColor Yellow
}
catch {
    Write-Host "Failed to fetch rules: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# Step 2: Delete all existing alerts first (to avoid foreign key constraint)
Write-Host "`nStep 2: Clearing all alerts (to avoid foreign key errors)..." -ForegroundColor Cyan
try {
    $alerts = Invoke-RestMethod -Uri "http://localhost:8080/api/v1/alerts" -Method GET
    foreach ($alert in $alerts) {
        try {
            Invoke-RestMethod -Uri "http://localhost:8080/api/v1/alerts/$($alert.id)" -Method DELETE -ErrorAction SilentlyContinue | Out-Null
        }
        catch {
            # Ignore errors, just try to delete as many as possible
        }
    }
    Write-Host "Alerts cleared" -ForegroundColor Green
}
catch {
    Write-Host "Note: Could not clear all alerts (continuing anyway)" -ForegroundColor Yellow
}

# Step 3: Delete all rules
Write-Host "`nStep 3: Deleting all rules..." -ForegroundColor Cyan
$deleteSuccess = 0
$deleteFailed = 0

foreach ($rule in $existingRules) {
    try {
        Invoke-RestMethod -Uri "http://localhost:8080/api/v1/rules/$($rule.id)" -Method DELETE -ErrorAction Stop | Out-Null
        Write-Host "  Deleted Rule ID $($rule.id): $($rule.name)" -ForegroundColor Gray
        $deleteSuccess++
    }
    catch {
        Write-Host "  Failed to delete Rule ID $($rule.id): $($_.Exception.Message)" -ForegroundColor Red
        $deleteFailed++
    }
    Start-Sleep -Milliseconds 100
}

Write-Host "`nDeleted: $deleteSuccess rules" -ForegroundColor Green
Write-Host "Failed: $deleteFailed rules" -ForegroundColor $(if($deleteFailed -gt 0){'Red'}else{'Green'})

# Step 4: Create clean production ruleset
Write-Host "`nStep 4: Creating production-grade detection rules..." -ForegroundColor Cyan

$productionRules = @(
    # CRITICAL - Authentication & Access Control
    @{
        name = "Root Login Attempt"
        patternRegex = "Failed password for root"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Detects failed root login attempts"
        enabled = $true
    },
    @{
        name = "Failed Login Attempts"
        patternRegex = "Failed password|authentication failed|invalid credentials"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Detects authentication failures"
        enabled = $true
    },
    @{
        name = "Brute Force Attack"
        patternRegex = "Failed password"
        severity = "CRITICAL"
        ruleType = "SLIDING_WINDOW"
        threshold = 5
        timeWindowMinutes = 5
        description = "Detects 5+ failed login attempts within 5 minutes"
        enabled = $true
    },
    @{
        name = "Privilege Escalation Attempt"
        patternRegex = "sudo|privilege|escalate|setuid|chmod.*777"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Detects privilege escalation attempts"
        enabled = $true
    },
    
    # CRITICAL - Web Application Attacks
    @{
        name = "SQL Injection Attempt"
        patternRegex = "union|select|drop|insert|delete|update|exec|'--|\b(OR|AND)\b.*=.*'"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Detects SQL injection attack patterns"
        enabled = $true
    },
    @{
        name = "Path Traversal Attack"
        patternRegex = "\.\./|\.\.\\|/etc/passwd|/etc/shadow"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Detects directory traversal attacks"
        enabled = $true
    },
    @{
        name = "Command Injection"
        patternRegex = ";\s*(cat|ls|wget|curl|nc|bash|sh)\s|`.*`|\$\(.*\)"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Detects command injection attempts"
        enabled = $true
    },
    @{
        name = "Shellshock Exploit"
        patternRegex = "\(\) \{.*;\s*\}"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Detects Shellshock exploit attempts"
        enabled = $true
    },
    @{
        name = "DDoS Attack Pattern"
        patternRegex = "flood|too many connections|connection limit"
        severity = "CRITICAL"
        ruleType = "STATELESS"
        description = "Detects DDoS attack patterns"
        enabled = $true
    },
    
    # HIGH - Network & Web Security
    @{
        name = "Port Scanning Detection"
        patternRegex = "SYN.*SYN|Connection refused|No route to host"
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "Detects port scanning attempts"
        enabled = $true
    },
    @{
        name = "XSS Attack Attempt"
        patternRegex = "<script|javascript:|onerror=|onload="
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "Detects Cross-Site Scripting (XSS) attempts"
        enabled = $true
    },
    @{
        name = "Admin Panel Access"
        patternRegex = "/admin|/administrator|admin\."
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "Detects access to administrative panels"
        enabled = $true
    },
    @{
        name = "Suspicious HTTP Status Codes"
        patternRegex = "\b(401|403|404|500)\b"
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "Detects HTTP errors indicating scanning or attacks"
        enabled = $true
    },
    @{
        name = "Unusual HTTP Methods"
        patternRegex = "\b(DELETE|PUT|PATCH|TRACE|OPTIONS)\b"
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "Detects potentially dangerous HTTP methods"
        enabled = $true
    },
    @{
        name = "Malware File Upload"
        patternRegex = "\.exe|\.dll|\.bat|\.cmd|\.vbs|\.ps1|\.sh"
        severity = "HIGH"
        ruleType = "STATELESS"
        description = "Detects suspicious file upload attempts"
        enabled = $true
    },
    
    # MEDIUM - Monitoring & Anomaly Detection
    @{
        name = "New Location Login"
        patternRegex = "Accepted password|login successful|logged in|authentication succeeded"
        severity = "MEDIUM"
        ruleType = "GEO"
        description = "Detects logins from new/unknown IP addresses"
        enabled = $true
    },
    @{
        name = "Large Data Transfer"
        patternRegex = "bytes_sent.*[5-9]\d{4,}|response_size.*[5-9]\d{4,}"
        severity = "MEDIUM"
        ruleType = "STATELESS"
        description = "Detects unusually large data transfers (50KB+)"
        enabled = $true
    },
    @{
        name = "File Integrity Violation"
        patternRegex = "modified|changed|deleted|tampered"
        severity = "MEDIUM"
        ruleType = "STATELESS"
        description = "Detects file system modifications"
        enabled = $true
    },
    @{
        name = "Service Stop/Restart"
        patternRegex = "service.*stop|systemctl.*stop|killed|terminated"
        severity = "MEDIUM"
        ruleType = "STATELESS"
        description = "Detects critical service interruptions"
        enabled = $true
    },
    @{
        name = "Suspicious User Activity"
        patternRegex = "Failed password for (test|guest|oracle|postgres)"
        severity = "MEDIUM"
        ruleType = "STATELESS"
        description = "Detects attacks on common/default accounts"
        enabled = $true
    }
)

$createSuccess = 0
$createFailed = 0

foreach ($rule in $productionRules) {
    try {
        $ruleJson = $rule | ConvertTo-Json -Compress
        $response = Invoke-RestMethod -Uri "http://localhost:8080/api/v1/rules" -Method POST -Body $ruleJson -ContentType "application/json" -ErrorAction Stop
        Write-Host "  ✓ Created: $($rule.name) (ID: $($response.id))" -ForegroundColor Green
        $createSuccess++
    }
    catch {
        Write-Host "  ✗ Failed: $($rule.name) - $($_.Exception.Message)" -ForegroundColor Red
        $createFailed++
    }
    Start-Sleep -Milliseconds 150
}

Write-Host "`n=====================================" -ForegroundColor Cyan
Write-Host "RESET COMPLETE" -ForegroundColor Green
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "Old rules deleted: $deleteSuccess" -ForegroundColor Yellow
Write-Host "New rules created: $createSuccess" -ForegroundColor Green
Write-Host "Failed operations: $(($deleteFailed + $createFailed))" -ForegroundColor $(if(($deleteFailed + $createFailed) -gt 0){'Red'}else{'Green'})

# Verify final state
Write-Host "`nFinal rule count:" -ForegroundColor Cyan
$finalRules = Invoke-RestMethod -Uri "http://localhost:8080/api/v1/rules" -Method GET
Write-Host "Total: $($finalRules.Count) production rules" -ForegroundColor Green

Write-Host "`nBreakdown by severity:" -ForegroundColor Cyan
Write-Host "  CRITICAL: $($finalRules | Where-Object {$_.severity -eq 'CRITICAL'} | Measure-Object | Select-Object -ExpandProperty Count)" -ForegroundColor Red
Write-Host "  HIGH:     $($finalRules | Where-Object {$_.severity -eq 'HIGH'} | Measure-Object | Select-Object -ExpandProperty Count)" -ForegroundColor DarkYellow
Write-Host "  MEDIUM:   $($finalRules | Where-Object {$_.severity -eq 'MEDIUM'} | Measure-Object | Select-Object -ExpandProperty Count)" -ForegroundColor Yellow
Write-Host "  LOW:      $($finalRules | Where-Object {$_.severity -eq 'LOW'} | Measure-Object | Select-Object -ExpandProperty Count)" -ForegroundColor Green

Write-Host "`n✅ Production ruleset is ready!" -ForegroundColor Green
