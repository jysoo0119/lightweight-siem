package com.siem.server.controller;

import com.siem.server.repository.AlertRepository;
import com.siem.server.repository.CorrelationRuleRepository;
import com.siem.server.repository.LogEntryRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/maintenance")
@CrossOrigin(origins = "http://localhost:3000")
public class MaintenanceController {

    private final CorrelationRuleRepository ruleRepository;
    private final AlertRepository alertRepository;
    private final LogEntryRepository logEntryRepository;

    public MaintenanceController(CorrelationRuleRepository ruleRepository,
                                 AlertRepository alertRepository,
                                 LogEntryRepository logEntryRepository) {
        this.ruleRepository = ruleRepository;
        this.alertRepository = alertRepository;
        this.logEntryRepository = logEntryRepository;
    }

    /**
     * Nuclear option: Delete ALL rules, alerts, and logs
     * USE WITH CAUTION - This will wipe your entire database
     */
    @DeleteMapping("/reset-all-rules")
    public ResponseEntity<Map<String, Object>> resetAllRules() {
        Map<String, Object> response = new HashMap<>();
        
        try {
            // Step 1: Delete all alerts first (foreign key dependency)
            long alertCount = alertRepository.count();
            alertRepository.deleteAll();
            
            // Step 2: Delete all logs
            long logCount = logEntryRepository.count();
            logEntryRepository.deleteAll();
            
            // Step 3: Delete all rules
            long ruleCount = ruleRepository.count();
            ruleRepository.deleteAll();
            
            response.put("success", true);
            response.put("alertsDeleted", alertCount);
            response.put("logsDeleted", logCount);
            response.put("rulesDeleted", ruleCount);
            response.put("message", "All rules, alerts, and logs have been deleted");
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            response.put("success", false);
            response.put("error", e.getMessage());
            return ResponseEntity.status(500).body(response);
        }
    }

    /**
     * Get current database statistics
     */
    @GetMapping("/stats")
    public ResponseEntity<Map<String, Object>> getStats() {
        Map<String, Object> stats = new HashMap<>();
        
        stats.put("totalRules", ruleRepository.count());
        stats.put("totalAlerts", alertRepository.count());
        stats.put("totalLogs", logEntryRepository.count());
        
        return ResponseEntity.ok(stats);
    }
}
