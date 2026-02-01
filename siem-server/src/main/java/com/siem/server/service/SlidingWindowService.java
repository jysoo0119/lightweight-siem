package com.siem.server.service;

import com.siem.server.model.Alert;
import com.siem.server.model.CorrelationRule;
import com.siem.server.model.LogEntry;
import com.siem.server.repository.AlertRepository;
import com.siem.server.repository.LogEntryRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.regex.Pattern;

/**
 * Service for sliding window pattern detection.
 * Detects threats based on event frequency within a time window (e.g., >5 failures in 5 minutes).
 */
@Service
public class SlidingWindowService {

    private static final Logger logger = LoggerFactory.getLogger(SlidingWindowService.class);

    private final LogEntryRepository logEntryRepository;
    private final AlertRepository alertRepository;

    public SlidingWindowService(LogEntryRepository logEntryRepository,
                                AlertRepository alertRepository) {
        this.logEntryRepository = logEntryRepository;
        this.alertRepository = alertRepository;
    }

    /**
     * Check if log matches a sliding window rule and threshold is exceeded.
     * If pattern matches, counts similar events in time window and triggers alert if threshold exceeded.
     */
    public void checkSlidingWindow(LogEntry log, CorrelationRule rule) {
        if (rule.getThreshold() == null || rule.getTimeWindowMinutes() == null) {
            logger.warn("Rule {} missing threshold or time window", rule.getName());
            return;
        }

        try {
            // Check if current log matches the pattern
            Pattern pattern = Pattern.compile(rule.getPatternRegex());
            if (!pattern.matcher(log.getRawMessage()).find()) {
                return; // Pattern doesn't match, skip
            }

            // Calculate time window start
            Instant windowStart = Instant.now().minus(rule.getTimeWindowMinutes(), ChronoUnit.MINUTES);
            String windowStartStr = windowStart.toString();

            // Count matching events in time window from same source
            
            // Use deepSearch to count events
            long count = logEntryRepository.deepSearch(
                    log.getLogType(),
                    log.getSourceIp(),
                    windowStartStr,
                    null,
                    null
            ).stream()
             .filter(entry -> pattern.matcher(entry.getRawMessage()).find())
             .count();

            logger.debug("Sliding window check: {} events from {} in last {} minutes", 
                    count, log.getSourceIp(), rule.getTimeWindowMinutes());

            // Trigger alert if threshold exceeded
            if (count >= rule.getThreshold()) {
                logger.warn("SLIDING WINDOW ALERT: Rule '{}' - {} events exceed threshold of {}", 
                        rule.getName(), count, rule.getThreshold());

                Alert alert = new Alert(
                        rule.getId(),
                        log.getId(),
                        String.format("Sliding window alert: %d events from %s in %d minutes (threshold: %d). %s",
                                count, log.getSourceIp(), rule.getTimeWindowMinutes(), 
                                rule.getThreshold(), rule.getDescription()),
                        rule.getSeverity()
                );

                alertRepository.save(alert);
                logger.info("Sliding window alert created: {} severity={}", alert.getId(), alert.getSeverity());
            }

        } catch (Exception e) {
            logger.error("Error checking sliding window rule {}: {}", rule.getId(), e.getMessage());
        }
    }
}
