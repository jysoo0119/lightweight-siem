package com.siem.server.controller;

import com.siem.server.model.Alert;
import com.siem.server.model.CorrelationRule;
import com.siem.server.model.LogEntry;
import com.siem.server.repository.AlertRepository;
import com.siem.server.repository.CorrelationRuleRepository;
import com.siem.server.repository.LogEntryRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * REST controller for detection engine operations.
 * Runs detection rules against logs and generates alerts.
 */
@RestController
@RequestMapping("/api/v1/detections")
public class DetectionController {

    private static final Logger logger = LoggerFactory.getLogger(DetectionController.class);

    private final LogEntryRepository logRepository;
    private final CorrelationRuleRepository ruleRepository;
    private final AlertRepository alertRepository;

    public DetectionController(LogEntryRepository logRepository, 
                            CorrelationRuleRepository ruleRepository,
                            AlertRepository alertRepository) {
        this.logRepository = logRepository;
        this.ruleRepository = ruleRepository;
        this.alertRepository = alertRepository;
    }

    /**
     * Run all enabled detection rules against all logs
     */
    @PostMapping("/run")
    public ResponseEntity<?> runDetections() {
        try {
            logger.info("Starting detection run");
            
            List<CorrelationRule> allRules = ruleRepository.findAll();
            List<CorrelationRule> enabledRules = new ArrayList<>();
            
            for (CorrelationRule rule : allRules) {
                if (rule.getEnabled() != null && rule.getEnabled().booleanValue()) {
                    enabledRules.add(rule);
                }
            }
            
            List<LogEntry> logs = logRepository.findAll();
            List<Alert> generatedAlerts = new ArrayList<>();
            
            logger.info("Running {} enabled rules against {} logs", enabledRules.size(), logs.size());
            
            for (CorrelationRule rule : enabledRules) {
                for (LogEntry log : logs) {
                    if (matchesRule(rule, log)) {
                        // Check if alert already exists
                        List<Alert> existingAlerts = alertRepository.findAll();
                        boolean alertExists = false;
                        for (Alert a : existingAlerts) {
                            if (a.getRuleId() != null && a.getRuleId().equals(rule.getId()) && 
                                a.getLogId() != null && a.getLogId().equals(log.getId())) {
                                alertExists = true;
                                break;
                            }
                        }
                        
                        if (!alertExists) {
                            Alert alert = new Alert(
                                    rule.getId(),
                                    log.getId(),
                                    "Rule '" + rule.getName() + "' matched log ID " + log.getId(),
                                    rule.getSeverity()
                            );
                            Alert saved = alertRepository.save(alert);
                            generatedAlerts.add(saved);
                            logger.info("Alert generated: rule={}, log={}, severity={}", 
                                    rule.getId(), log.getId(), rule.getSeverity());
                        }
                    }
                }
            }
            
            logger.info("Detection run complete. Generated {} new alerts", generatedAlerts.size());
            return ResponseEntity.ok(generatedAlerts);
            
        } catch (Exception e) {
            logger.error("Error running detections", e);
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }

    /**
     * Run specific rule against all logs
     */
    @PostMapping("/run/{ruleId}")
    public ResponseEntity<?> runDetectionForRule(@PathVariable("ruleId") Long ruleId) {
        try {
            logger.info("Running detection for rule ID: {}", ruleId);
            
            java.util.Optional<CorrelationRule> ruleOpt = ruleRepository.findById(ruleId);
            if (!ruleOpt.isPresent()) {
                return ResponseEntity.status(404).body("Rule not found");
            }
            
            CorrelationRule rule = ruleOpt.get();
            if (rule.getEnabled() == null || !rule.getEnabled().booleanValue()) {
                return ResponseEntity.status(400).body("Rule is not enabled");
            }
            
            List<LogEntry> logs = logRepository.findAll();
            List<Alert> generatedAlerts = new ArrayList<>();
            
            logger.info("Checking {} logs against rule {}", logs.size(), ruleId);
            
            for (LogEntry log : logs) {
                if (matchesRule(rule, log)) {
                    // Check if alert already exists for this rule-log combination
                    List<Alert> existingAlerts = alertRepository.findAll();
                    boolean alertExists = false;
                    for (Alert a : existingAlerts) {
                        if (a.getRuleId() != null && a.getRuleId().equals(rule.getId()) && 
                            a.getLogId() != null && a.getLogId().equals(log.getId())) {
                            alertExists = true;
                            break;
                        }
                    }
                    
                    if (!alertExists) {
                        Alert alert = new Alert(
                                rule.getId(),
                                log.getId(),
                                "Rule '" + rule.getName() + "' matched log ID " + log.getId(),
                                rule.getSeverity()
                        );
                        Alert saved = alertRepository.save(alert);
                        generatedAlerts.add(saved);
                        logger.info("Generated alert for rule {} on log {}", ruleId, log.getId());
                    }
                }
            }
            
            logger.info("Rule detection complete. Generated {} new alerts", generatedAlerts.size());
            return ResponseEntity.ok(generatedAlerts);
            
        } catch (Exception e) {
            logger.error("Error running rule detection", e);
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }

    /**
     * Get all generated alerts
     */
    @GetMapping("/alerts")
    public ResponseEntity<?> getAlerts() {
        try {
            List<Alert> alerts = alertRepository.findAll();
            logger.info("Retrieved {} alerts", alerts.size());
            return ResponseEntity.ok(alerts);
        } catch (Exception e) {
            logger.error("Error retrieving alerts", e);
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }

    /**
     * Check if a log matches a detection rule
     */
    private boolean matchesRule(CorrelationRule rule, LogEntry log) {
        try {
            String pattern = rule.getPatternRegex();
            
            // For STATELESS rules, check raw message and normalized fields
            if ("STATELESS".equals(rule.getRuleType())) {
                Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);
                
                // Check raw message
                if (log.getRawMessage() != null && p.matcher(log.getRawMessage()).find()) {
                    return true;
                }
                
                // Check normalized fields
                if (log.getNormalizedFields() != null && p.matcher(log.getNormalizedFields()).find()) {
                    return true;
                }
            }
            
            return false;
        } catch (Exception e) {
            logger.warn("Error matching rule {} against log {}: {}", rule.getId(), log.getId(), e.getMessage());
            return false;
        }
    }
}
