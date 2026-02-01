package com.siem.server.controller;

import com.siem.server.repository.AlertRepository;
import com.siem.server.repository.CorrelationRuleRepository;
import com.siem.server.repository.LogEntryRepository;
import com.siem.server.repository.LogSourceRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.Map;

/**
 * Dashboard controller providing statistics for monitoring UI.
 * Returns collector health, alert counts, and log volume metrics.
 */
@RestController
@RequestMapping("/api/v1/dashboard")
public class DashboardController {

    private final LogSourceRepository logSourceRepository;
    private final AlertRepository alertRepository;
    private final LogEntryRepository logEntryRepository;
    private final CorrelationRuleRepository ruleRepository;

    public DashboardController(LogSourceRepository logSourceRepository,
                              AlertRepository alertRepository,
                              LogEntryRepository logEntryRepository,
                              CorrelationRuleRepository ruleRepository) {
        this.logSourceRepository = logSourceRepository;
        this.alertRepository = alertRepository;
        this.logEntryRepository = logEntryRepository;
        this.ruleRepository = ruleRepository;
    }

    /**
     * Get dashboard statistics.
     * GET /api/v1/dashboard/stats
     * 
     * Returns:
     * {
     *   "total_logs_today": 123,
     *   "active_alerts_by_severity": {
     *     "CRITICAL": 2,
     *     "HIGH": 5,
     *     "MEDIUM": 10,
     *     "LOW": 3
     *   },
     *   "active_rules_count": 20
     * }
     */
    @GetMapping("/stats")
    public ResponseEntity<Map<String, Object>> getStats() {
        Map<String, Object> stats = new HashMap<>();

        // Count logs from today (00:00:00 to now)
        LocalDate today = LocalDate.now();
        OffsetDateTime startOfDay = today.atStartOfDay(ZoneId.systemDefault()).toOffsetDateTime();
        OffsetDateTime now = OffsetDateTime.now();
        
        long logsToday = logEntryRepository.findAll().stream()
            .filter(log -> log.getTimestamp() != null && 
                          log.getTimestamp().isAfter(startOfDay) && 
                          log.getTimestamp().isBefore(now))
            .count();
        stats.put("total_logs_today", logsToday);

        // Count alerts by severity
        Map<String, Long> alertsBySeverity = new HashMap<>();
        alertsBySeverity.put("CRITICAL", 0L);
        alertsBySeverity.put("HIGH", 0L);
        alertsBySeverity.put("MEDIUM", 0L);
        alertsBySeverity.put("LOW", 0L);

        for (com.siem.server.model.Alert alert : alertRepository.findAll()) {
            String severity = alert.getSeverity();
            if (severity != null) {
                alertsBySeverity.put(severity, alertsBySeverity.getOrDefault(severity, 0L) + 1);
            }
        }
        stats.put("active_alerts_by_severity", alertsBySeverity);

        // Count total active rules
        long activeRulesCount = ruleRepository.findAll().stream()
            .filter(rule -> rule.isEnabled())
            .count();
        stats.put("active_rules_count", activeRulesCount);

        return ResponseEntity.ok(stats);
    }
}
