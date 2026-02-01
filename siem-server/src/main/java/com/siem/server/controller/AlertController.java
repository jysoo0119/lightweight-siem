package com.siem.server.controller;

import com.siem.server.dto.AlertDetailResponse;
import com.siem.server.model.Alert;
import com.siem.server.model.LogEntry;
import com.siem.server.model.CorrelationRule;
import com.siem.server.repository.AlertRepository;
import com.siem.server.repository.LogEntryRepository;
import com.siem.server.repository.CorrelationRuleRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

@RestController
@RequestMapping("/api/v1")
public class AlertController {

    private final AlertRepository alertRepository;
    private final LogEntryRepository logRepository;
    private final CorrelationRuleRepository ruleRepository;

    public AlertController(AlertRepository alertRepository, 
                           LogEntryRepository logRepository,
                           CorrelationRuleRepository ruleRepository) {
        this.alertRepository = alertRepository;
        this.logRepository = logRepository;
        this.ruleRepository = ruleRepository;
    }

    @GetMapping("/alerts")
    public ResponseEntity<List<AlertDetailResponse>> getAlerts() {
        List<Alert> alerts = alertRepository.findAll();
        List<AlertDetailResponse> responses = new ArrayList<>();

        for (Alert alert : alerts) {
            // Fetch related log and rule
            Optional<LogEntry> log = logRepository.findById(alert.getLogId());
            Optional<CorrelationRule> rule = ruleRepository.findById(alert.getRuleId());

            String logSourceIp = log.map(LogEntry::getSourceIp).orElse("UNKNOWN");
            String logRawContent = log.map(LogEntry::getRawMessage).orElse("N/A");
            String ruleName = rule.map(CorrelationRule::getName).orElse("UNKNOWN");
            String ruleSeverity = rule.map(CorrelationRule::getSeverity).orElse("UNKNOWN");

            AlertDetailResponse response = new AlertDetailResponse(
                    alert.getId(),
                    alert.getRuleId(),
                    ruleName,
                    ruleSeverity,
                    alert.getLogId(),
                    logSourceIp,
                    logRawContent,
                    alert.getSeverity(),
                    alert.getStatus(),
                    alert.getCreatedAt()
            );
            responses.add(response);
        }

        return ResponseEntity.ok(responses);
    }
}
