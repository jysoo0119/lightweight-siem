package com.siem.server.controller;

import com.siem.server.model.CorrelationRule;
import com.siem.server.repository.CorrelationRuleRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Optional;

/**
 * REST controller for detection rules management.
 * Supports creating, reading, and managing detection rules.
 */
@RestController
@RequestMapping("/api/v1/rules")
public class RulesController {

    private static final Logger logger = LoggerFactory.getLogger(RulesController.class);

    private final CorrelationRuleRepository ruleRepository;

    public RulesController(CorrelationRuleRepository ruleRepository) {
        this.ruleRepository = ruleRepository;
    }

    /**
     * Create a new detection rule.
     * Example request:
     * {
     *   "name": "High HTTP Status",
     *   "description": "Alert on 404 or 500",
     *   "ruleType": "STATELESS",
     *   "jsonPath": "response_code",
     *   "patternRegex": "404|500",
     *   "severity": "HIGH",
     *   "enabled": true
     * }
     */
    @PostMapping
    public ResponseEntity<?> createRule(@RequestBody CorrelationRule rule) {
        try {
            logger.info("Creating detection rule: {}", rule.getName());
            
            // Default severity if not provided
            if (rule.getSeverity() == null) {
                rule.setSeverity("MEDIUM");
            }
            
            // Default ruleType if not provided
            if (rule.getRuleType() == null) {
                rule.setRuleType("STATELESS");
            }
            
            // Default enabled if not provided
            if (rule.getEnabled() == null) {
                rule.setEnabled(true);
            }
            
            CorrelationRule saved = ruleRepository.save(rule);
            logger.info("Rule created with ID: {}", saved.getId());
            return ResponseEntity.ok(saved);

        } catch (Exception e) {
            logger.error("Error creating rule", e);
            return ResponseEntity.status(400).body("Error: " + e.getMessage());
        }
    }

    /**
     * Get all detection rules
     */
    @GetMapping
    public ResponseEntity<?> getAllRules() {
        try {
            List<CorrelationRule> rules = ruleRepository.findAll();
            logger.info("Retrieved {} rules", rules.size());
            return ResponseEntity.ok(rules);
        } catch (Exception e) {
            logger.error("Error retrieving rules", e);
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }

    /**
     * Get a specific rule by ID
     */
    @GetMapping("/{id}")
    public ResponseEntity<?> getRule(@PathVariable Long id) {
        try {
            Optional<CorrelationRule> rule = ruleRepository.findById(id);
            if (rule.isPresent()) {
                logger.info("Retrieved rule ID: {}", id);
                return ResponseEntity.ok(rule.get());
            } else {
                return ResponseEntity.status(404).body("Rule not found");
            }
        } catch (Exception e) {
            logger.error("Error retrieving rule", e);
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }

    /**
     * Update a detection rule
     */
    @PutMapping("/{id}")
    public ResponseEntity<?> updateRule(@PathVariable Long id, @RequestBody CorrelationRule updatedRule) {
        try {
            Optional<CorrelationRule> existing = ruleRepository.findById(id);
            if (!existing.isPresent()) {
                return ResponseEntity.status(404).body("Rule not found");
            }
            
            CorrelationRule rule = existing.get();
            if (updatedRule.getName() != null) rule.setName(updatedRule.getName());
            if (updatedRule.getDescription() != null) rule.setDescription(updatedRule.getDescription());
            if (updatedRule.getPatternRegex() != null) rule.setPatternRegex(updatedRule.getPatternRegex());
            if (updatedRule.getSeverity() != null) rule.setSeverity(updatedRule.getSeverity());
            if (updatedRule.getRuleType() != null) rule.setRuleType(updatedRule.getRuleType());
            if (updatedRule.getEnabled() != null) rule.setEnabled(updatedRule.getEnabled());
            if (updatedRule.getThreshold() != null) rule.setThreshold(updatedRule.getThreshold());
            if (updatedRule.getTimeWindowMinutes() != null) rule.setTimeWindowMinutes(updatedRule.getTimeWindowMinutes());
            
            CorrelationRule saved = ruleRepository.save(rule);
            logger.info("Rule updated: ID {}", id);
            return ResponseEntity.ok(saved);

        } catch (Exception e) {
            logger.error("Error updating rule", e);
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }

    /**
     * Delete a detection rule
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<?> deleteRule(@PathVariable Long id) {
        try {
            Optional<CorrelationRule> rule = ruleRepository.findById(id);
            if (!rule.isPresent()) {
                return ResponseEntity.status(404).body("Rule not found");
            }
            
            // Simply disable the rule instead of deleting to avoid foreign key conflicts
            CorrelationRule existingRule = rule.get();
            existingRule.setEnabled(false);
            ruleRepository.save(existingRule);
            
            logger.info("Rule disabled: ID {}", id);
            return ResponseEntity.ok().body("{\"message\": \"Rule disabled successfully\", \"id\": " + id + "}");

        } catch (Exception e) {
            logger.error("Error disabling rule", e);
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }
}
