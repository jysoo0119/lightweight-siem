package com.siem.server.service;

import com.siem.server.model.Alert;
import com.siem.server.model.CorrelationRule;
import com.siem.server.model.LogEntry;
import com.siem.server.model.UserIpHistory;
import com.siem.server.repository.AlertRepository;
import com.siem.server.repository.UserIpHistoryRepository;
import org.json.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.OffsetDateTime;
import java.util.regex.Pattern;

/**
 * Service for geographic anomaly detection.
 * Detects logins from new/unknown IP addresses for users (FR-18).
 */
@Service
public class GeoAnomalyService {

    private static final Logger logger = LoggerFactory.getLogger(GeoAnomalyService.class);

    private final UserIpHistoryRepository historyRepository;
    private final AlertRepository alertRepository;

    public GeoAnomalyService(UserIpHistoryRepository historyRepository,
                            AlertRepository alertRepository) {
        this.historyRepository = historyRepository;
        this.alertRepository = alertRepository;
    }

    /**
     * Check for geo anomaly: if user logs in from new IP, trigger alert and record it.
     * Extracts username from normalized_fields JSON.
     */
    public void checkGeoAnomaly(LogEntry log, CorrelationRule rule) {
        try {
            // Check if log matches pattern (successful login)
            Pattern pattern = Pattern.compile(rule.getPatternRegex());
            if (!pattern.matcher(log.getRawMessage()).find()) {
                return; // Not a successful login
            }

            // Extract username from normalized_fields
            String userName = extractUsername(log);
            if (userName == null || userName.isEmpty()) {
                logger.debug("No username found in log {}", log.getId());
                return;
            }

            String ipAddress = log.getSourceIp();
            if (ipAddress == null) {
                return;
            }

            // Check if (user, IP) combination exists in history
            java.util.Optional<UserIpHistory> existing = historyRepository.findByUserNameAndIpAddress(userName, ipAddress);

            if (existing.isEmpty()) {
                // New location detected!
                logger.warn("GEO ANOMALY: User '{}' logged in from new IP {}", userName, ipAddress);

                // Create alert
                Alert alert = new Alert(
                        rule.getId(),
                        log.getId(),
                        String.format("New location alert: User '%s' logged in from unknown IP %s. %s",
                                userName, ipAddress, rule.getDescription()),
                        rule.getSeverity()
                );
                alertRepository.save(alert);
                logger.info("Geo anomaly alert created: {} severity={}", alert.getId(), alert.getSeverity());

                // Record this (user, IP) for future reference
                UserIpHistory history = new UserIpHistory(userName, ipAddress);
                historyRepository.save(history);
                logger.info("Recorded new user-IP association: {} from {}", userName, ipAddress);
            } else {
                // Known location, update last_seen
                UserIpHistory history = existing.get();
                history.setLastSeen(OffsetDateTime.now());
                historyRepository.save(history);
                logger.debug("Updated last_seen for {}-{}", userName, ipAddress);
            }

        } catch (Exception e) {
            logger.error("Error checking geo anomaly for log {}: {}", log.getId(), e.getMessage());
        }
    }

    /**
     * Extract username from normalized_fields JSON.
     * Looks for common username field names.
     */
    private String extractUsername(LogEntry log) {
        if (log.getNormalizedFields() == null) {
            return null;
        }

        try {
            JSONObject fields = new JSONObject(log.getNormalizedFields());
            
            // Try common field names
            if (fields.has("user")) {
                return fields.getString("user");
            }
            if (fields.has("username")) {
                return fields.getString("username");
            }
            if (fields.has("user_name")) {
                return fields.getString("user_name");
            }

            // Parse from message field if available
            if (fields.has("message")) {
                String message = fields.getString("message");
                // Try to extract "for <user>" pattern
                Pattern userPattern = Pattern.compile("for\\s+(\\w+)");
                java.util.regex.Matcher matcher = userPattern.matcher(message);
                if (matcher.find()) {
                    return matcher.group(1);
                }
            }

        } catch (Exception e) {
            logger.warn("Failed to parse normalized_fields for log {}: {}", log.getId(), e.getMessage());
        }

        return null;
    }
}
