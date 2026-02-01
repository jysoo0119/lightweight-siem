package com.siem.server.service;

import com.siem.server.model.Alert;
import com.siem.server.model.CorrelationRule;
import com.siem.server.model.LogEntry;
import com.siem.server.repository.AlertRepository;
import com.siem.server.repository.CorrelationRuleRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.regex.Pattern;

/**
 * Advanced detection service supporting multiple rule types:
 * - STATELESS: Simple regex matching on raw message
 * - SLIDING_WINDOW: Time-based pattern detection (Task 4.3)
 * - GEO: Geographic anomaly detection (Task 4.4)
 */
@Service
public class DetectionService {

    private static final Logger logger = LoggerFactory.getLogger(DetectionService.class);

    private final CorrelationRuleRepository ruleRepository;
    private final AlertRepository alertRepository;
    private final SlidingWindowService slidingWindowService;
    private final GeoAnomalyService geoAnomalyService;

    public DetectionService(CorrelationRuleRepository ruleRepository,
                           AlertRepository alertRepository,
                           SlidingWindowService slidingWindowService,
                           GeoAnomalyService geoAnomalyService) {
        this.ruleRepository = ruleRepository;
        this.alertRepository = alertRepository;
        this.slidingWindowService = slidingWindowService;
        this.geoAnomalyService = geoAnomalyService;
    }

    /**
     * Check log against all enabled rules based on rule type.
     */
    public void checkStateless(LogEntry log) {
        List<CorrelationRule> rules = ruleRepository.findAll();
        
        for (CorrelationRule rule : rules) {
            // Skip if not enabled
            if (!Boolean.TRUE.equals(rule.getEnabled())) {
                continue;
            }

            // Route to appropriate detection service based on rule type
            if ("STATELESS".equals(rule.getRuleType())) {
                checkStatelessRule(log, rule);
            } else if ("SLIDING_WINDOW".equals(rule.getRuleType())) {
                slidingWindowService.checkSlidingWindow(log, rule);
            } else if ("GEO".equals(rule.getRuleType())) {
                geoAnomalyService.checkGeoAnomaly(log, rule);
            }
        }
    }

    /**
     * Check log against a single stateless rule (simple regex matching).
     */
    private void checkStatelessRule(LogEntry log, CorrelationRule rule) {

        try {
            Pattern pattern = Pattern.compile(rule.getPatternRegex());
            String content = log.getRawMessage();
            
            if (content != null && pattern.matcher(content).find()) {
                logger.warn("THREAT DETECTED: Rule '{}' matched log {}", 
                        rule.getName(), log.getId());
                
                // Create alert with severity from rule
                Alert alert = new Alert(
                        rule.getId(),
                        log.getId(),
                        String.format("Rule '%s' triggered: %s", 
                                rule.getName(), 
                                rule.getDescription()),
                        rule.getSeverity()
                );
                
                alertRepository.save(alert);
                logger.info("Alert created: {} severity={}", alert.getId(), alert.getSeverity());
            }
        } catch (Exception e) {
            logger.error("Error checking rule {}: {}", rule.getId(), e.getMessage());
        }
    }
}
