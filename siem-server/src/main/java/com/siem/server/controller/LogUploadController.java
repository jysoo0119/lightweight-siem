package com.siem.server.controller;

import com.siem.server.model.LogEntry;
import com.siem.server.model.CorrelationRule;
import com.siem.server.model.Alert;
import com.siem.server.repository.LogEntryRepository;
import com.siem.server.repository.CorrelationRuleRepository;
import com.siem.server.repository.AlertRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.time.OffsetDateTime;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/api/v1/upload")
@CrossOrigin(origins = "*")
public class LogUploadController {

    @Autowired
    private LogEntryRepository logEntryRepository;

    @Autowired
    private CorrelationRuleRepository ruleRepository;

    @Autowired
    private AlertRepository alertRepository;

    // Log type detection patterns
    private static final Pattern APACHE_PATTERN = Pattern.compile(
        "^([\\d.:a-fA-F]+)\\s+-\\s+([^\\s]+)\\s+\\[([^\\]]+)\\]\\s+\"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\\s+([^\\s]+)\\s+HTTP/([\\d.]+)\"\\s+(\\d+)\\s+(\\d+|-)");
    
    private static final Pattern SYSLOG_PATTERN = Pattern.compile(
        "^([A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})\\s+([^\\s]+)\\s+([^\\[\\s:]+)(\\[(\\d+)\\])?:\\s+(.*)");
    
    private static final Pattern WINDOWS_EVENT_PATTERN = Pattern.compile(
        "\\[/Date\\(\\d+\\)/\\]|EventID=(\\d+)|ProviderName=([^\\s]+)");
    
    private static final Pattern IIS_PATTERN = Pattern.compile(
        "^(\\d{4}-\\d{2}-\\d{2})\\s+(\\d{2}:\\d{2}:\\d{2})\\s+([^\\s]+)\\s+(GET|POST|PUT|DELETE)");

    @PostMapping("/analyze")
    public ResponseEntity<Map<String, Object>> uploadAndAnalyze(@RequestParam("file") MultipartFile file) {
        Map<String, Object> response = new HashMap<>();
        
        try {
            // Read file
            BufferedReader reader = new BufferedReader(new InputStreamReader(file.getInputStream()));
            List<String> lines = new ArrayList<>();
            String line;
            int lineCount = 0;
            
            while ((line = reader.readLine()) != null && lineCount < 10000) { // Max 10k lines
                if (!line.trim().isEmpty()) {
                    lines.add(line);
                    lineCount++;
                }
            }
            reader.close();

            if (lines.isEmpty()) {
                response.put("error", "File is empty or unreadable");
                return ResponseEntity.badRequest().body(response);
            }

            // Detect log type
            String detectedType = detectLogType(lines);
            response.put("detectedLogType", detectedType);
            response.put("totalLines", lines.size());
            response.put("fileName", file.getOriginalFilename());

            // Check if file is supported
            if ("UNSUPPORTED".equals(detectedType)) {
                response.put("error", "File format not supported. Only WEB_ACCESS, syslog, WINDOWS_EVENT, and IIS log formats are accepted.");
                response.put("status", "unsupported");
                return ResponseEntity.badRequest().body(response);
            }

            // Parse logs and store
            List<LogEntry> parsedLogs = new ArrayList<>();
            int successfulParse = 0;
            int failedParse = 0;

            for (String logLine : lines) {
                LogEntry entry = parseLogLine(logLine, detectedType);
                if (entry != null) {
                    parsedLogs.add(entry);
                    successfulParse++;
                } else {
                    failedParse++;
                }
            }

            // DON'T save to database - just analyze in memory
            // logEntryRepository.saveAll(parsedLogs);

            // Analyze for threats (in-memory only)
            Map<String, Object> threatAnalysis = analyzeThreatLevel(parsedLogs);
            
            response.put("parsingStats", Map.of(
                "successful", successfulParse,
                "failed", failedParse,
                "parseRate", String.format("%.1f%%", (successfulParse * 100.0 / lines.size()))
            ));
            
            response.put("threatAnalysis", threatAnalysis);
            response.put("logsStored", parsedLogs.size());
            response.put("status", "success");

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            response.put("error", "Failed to process file: " + e.getMessage());
            return ResponseEntity.badRequest().body(response);
        }
    }

    private String detectLogType(List<String> lines) {
        int apacheCount = 0;
        int syslogCount = 0;
        int windowsCount = 0;
        int iisCount = 0;

        // Sample first 50 lines
        int sampleSize = Math.min(50, lines.size());
        
        for (int i = 0; i < sampleSize; i++) {
            String line = lines.get(i);
            
            if (APACHE_PATTERN.matcher(line).find()) {
                apacheCount++;
            }
            if (SYSLOG_PATTERN.matcher(line).find()) {
                syslogCount++;
            }
            if (WINDOWS_EVENT_PATTERN.matcher(line).find()) {
                windowsCount++;
            }
            if (IIS_PATTERN.matcher(line).find()) {
                iisCount++;
            }
        }

        // Determine type based on highest match count
        int maxCount = Math.max(Math.max(apacheCount, syslogCount), Math.max(windowsCount, iisCount));
        
        if (maxCount == 0) {
            return "UNSUPPORTED";
        } else if (maxCount == apacheCount) {
            return "WEB_ACCESS";
        } else if (maxCount == syslogCount) {
            return "syslog";
        } else if (maxCount == windowsCount) {
            return "WINDOWS_EVENT";
        } else {
            return "IIS";
        }
    }

    private LogEntry parseLogLine(String line, String logType) {
        LogEntry entry = new LogEntry();
        entry.setRawMessage(line);
        entry.setLogType(logType);

        try {
            switch (logType) {
                case "WEB_ACCESS":
                    parseApacheLog(entry, line);
                    break;
                case "syslog":
                    parseSyslog(entry, line);
                    break;
                case "WINDOWS_EVENT":
                    parseWindowsEvent(entry, line);
                    break;
                default:
                    entry.setSourceIp("unknown");
                    entry.setHostName("uploaded-file");
                    entry.setNormalizedFields("{}");
            }
            return entry;
        } catch (Exception e) {
            return null;
        }
    }

    private void parseApacheLog(LogEntry entry, String line) {
        Matcher matcher = APACHE_PATTERN.matcher(line);
        if (matcher.find()) {
            String clientIp = matcher.group(1);
            String method = matcher.group(4);
            String resource = matcher.group(5);
            String statusCode = matcher.group(7);
            String bytes = matcher.group(8);

            entry.setSourceIp(clientIp);
            entry.setHostName("web-server");
            
            Map<String, Object> fields = new HashMap<>();
            fields.put("method", method);
            fields.put("resource", resource);
            fields.put("status_code", Integer.parseInt(statusCode));
            fields.put("bytes_sent", bytes.equals("-") ? 0 : Integer.parseInt(bytes));
            fields.put("client_ip", clientIp);
            
            try {
                entry.setNormalizedFields(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(fields));
            } catch (Exception e) {
                entry.setNormalizedFields("{}");
            }
        }
    }

    private void parseSyslog(LogEntry entry, String line) {
        Matcher matcher = SYSLOG_PATTERN.matcher(line);
        if (matcher.find()) {
            String hostname = matcher.group(2);
            String process = matcher.group(3);
            String message = matcher.group(6);

            entry.setHostName(hostname);
            entry.setSourceIp("127.0.0.1");
            
            Map<String, Object> fields = new HashMap<>();
            fields.put("process", process);
            fields.put("message", message);
            fields.put("hostname", hostname);
            
            try {
                entry.setNormalizedFields(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(fields));
            } catch (Exception e) {
                entry.setNormalizedFields("{}");
            }
        }
    }

    private void parseWindowsEvent(LogEntry entry, String line) {
        entry.setHostName("windows-host");
        entry.setSourceIp("127.0.0.1");
        
        Map<String, Object> fields = new HashMap<>();
        
        Matcher matcher = WINDOWS_EVENT_PATTERN.matcher(line);
        if (matcher.find()) {
            if (matcher.group(1) != null) {
                fields.put("event_id", matcher.group(1));
            }
            if (matcher.group(2) != null) {
                fields.put("provider", matcher.group(2));
            }
        }
        
        try {
            entry.setNormalizedFields(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(fields));
        } catch (Exception e) {
            entry.setNormalizedFields("{}");
        }
    }

    private Map<String, Object> analyzeThreatLevel(List<LogEntry> logs) {
        Map<String, Object> analysis = new HashMap<>();
        
        // Get all active rules
        List<CorrelationRule> rules = ruleRepository.findAll().stream()
            .filter(r -> r.isEnabled())
            .toList();

        int criticalCount = 0;
        int highCount = 0;
        int mediumCount = 0;
        int lowCount = 0;
        List<String> detectedThreats = new ArrayList<>();
        Set<String> matchedPatterns = new HashSet<>();

        // Check each log against rules
        Map<Long, Integer> ruleMatchCounts = new HashMap<>();
        
        for (LogEntry log : logs) {
            for (CorrelationRule rule : rules) {
                Pattern pattern = Pattern.compile(rule.getPatternRegex(), Pattern.CASE_INSENSITIVE);
                if (pattern.matcher(log.getRawMessage()).find()) {
                    ruleMatchCounts.put(rule.getId(), ruleMatchCounts.getOrDefault(rule.getId(), 0) + 1);
                }
            }
        }
        
        // Now evaluate rules based on their type
        for (CorrelationRule rule : rules) {
            int matchCount = ruleMatchCounts.getOrDefault(rule.getId(), 0);
            boolean triggered = false;
            
            if ("STATELESS".equals(rule.getRuleType())) {
                // STATELESS: Fire for each match
                triggered = matchCount > 0;
                if (triggered) {
                    matchedPatterns.add(rule.getName());
                    switch (rule.getSeverity()) {
                        case "CRITICAL": criticalCount += matchCount; break;
                        case "HIGH": highCount += matchCount; break;
                        case "MEDIUM": mediumCount += matchCount; break;
                        case "LOW": lowCount += matchCount; break;
                    }
                }
            } else if ("SLIDING_WINDOW".equals(rule.getRuleType())) {
                // SLIDING_WINDOW: Only fire if threshold exceeded
                if (matchCount >= rule.getThreshold()) {
                    triggered = true;
                    matchedPatterns.add(rule.getName());
                    // Count as ONE threat (not per match)
                    switch (rule.getSeverity()) {
                        case "CRITICAL": criticalCount++; break;
                        case "HIGH": highCount++; break;
                        case "MEDIUM": mediumCount++; break;
                        case "LOW": lowCount++; break;
                    }
                }
            } else if ("GEO".equals(rule.getRuleType())) {
                // GEO: Would need geo-location logic, for now treat as STATELESS
                if (matchCount > 0) {
                    triggered = true;
                    matchedPatterns.add(rule.getName());
                    switch (rule.getSeverity()) {
                        case "CRITICAL": criticalCount++; break;
                        case "HIGH": highCount++; break;
                        case "MEDIUM": mediumCount++; break;
                        case "LOW": lowCount++; break;
                    }
                }
            }
            
            if (triggered && detectedThreats.size() < 10) {
                detectedThreats.add(rule.getName() + " (" + rule.getSeverity() + ")");
            }
        }

        int totalThreats = criticalCount + highCount + mediumCount + lowCount;
        
        analysis.put("totalMatches", totalThreats);
        analysis.put("severityBreakdown", Map.of(
            "CRITICAL", criticalCount,
            "HIGH", highCount,
            "MEDIUM", mediumCount,
            "LOW", lowCount
        ));
        analysis.put("detectedPatterns", new ArrayList<>(matchedPatterns));
        analysis.put("topThreats", detectedThreats);
        
        // Health assessment
        String healthStatus;
        if (criticalCount > 0) {
            healthStatus = "CRITICAL - Immediate attention required!";
        } else if (highCount > 5) {
            healthStatus = "WARNING - Multiple high-severity issues detected";
        } else if (mediumCount > 10) {
            healthStatus = "CAUTION - Monitor for potential issues";
        } else if (totalThreats > 0) {
            healthStatus = "HEALTHY - Minor issues detected";
        } else {
            healthStatus = "HEALTHY - No suspicious activity detected";
        }
        
        analysis.put("healthStatus", healthStatus);
        analysis.put("riskScore", calculateRiskScore(criticalCount, highCount, mediumCount, lowCount));

        return analysis;
    }

    private int calculateRiskScore(int critical, int high, int medium, int low) {
        // Risk score out of 100
        int score = (critical * 25) + (high * 10) + (medium * 5) + (low * 2);
        return Math.min(100, score);
    }
}
