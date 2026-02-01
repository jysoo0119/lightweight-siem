package com.siem.server.service;

import com.siem.server.model.LogEntry;
import com.siem.server.model.CorrelationRule;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

/**
 * Correlation engine orchestrates different detection strategies.
 */
@Service
public class CorrelationEngine {
    
    private final DetectionService detectionService;

    public CorrelationEngine(DetectionService detectionService) {
        this.detectionService = detectionService;
    }

    /**
     * Analyze log entry against all detection rules.
     * Currently uses stateless detection only.
     */
    public List<CorrelationRule> analyze(LogEntry logEntry) {
        // Delegate to DetectionService for stateless rule checking
        detectionService.checkStateless(logEntry);
        
        // Return empty list for backward compatibility
        // (Future: could return matched rules from DetectionService)
        return new ArrayList<>();
    }
}
