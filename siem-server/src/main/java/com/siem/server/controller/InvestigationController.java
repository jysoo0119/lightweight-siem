package com.siem.server.controller;

import com.siem.server.model.Investigation;
import com.siem.server.repository.AlertRepository;
import com.siem.server.repository.InvestigationRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/alerts")
public class InvestigationController {

    private static final Logger logger = LoggerFactory.getLogger(InvestigationController.class);

    private final InvestigationRepository investigationRepository;
    private final AlertRepository alertRepository;

    public InvestigationController(InvestigationRepository investigationRepository,
                                  AlertRepository alertRepository) {
        this.investigationRepository = investigationRepository;
        this.alertRepository = alertRepository;
    }

    /**
     * Assign an alert to a user for investigation.
     * POST /api/v1/alerts/{alertId}/assign
     * Body: {"userId": "analyst1"}
     */
    @PostMapping("/{alertId}/assign")
    public ResponseEntity<?> assignAlert(@PathVariable("alertId") Long alertId,
                                        @RequestBody Map<String, String> request) {
        try {
            // Check if alert exists
            if (!alertRepository.existsById(alertId)) {
                return ResponseEntity.status(404).body("Alert not found");
            }

            String userId = request.get("userId");
            if (userId == null || userId.isEmpty()) {
                return ResponseEntity.badRequest().body("userId is required");
            }

            // Check if investigation already exists
            java.util.Optional<Investigation> existing = investigationRepository.findByAlertId(alertId);
            Investigation investigation;

            if (existing.isPresent()) {
                // Update existing investigation
                investigation = existing.get();
                investigation.setAssignedTo(userId);
                logger.info("Reassigning alert {} to user {}", alertId, userId);
            } else {
                // Create new investigation
                investigation = new Investigation(alertId, userId);
                logger.info("Assigning alert {} to user {}", alertId, userId);
            }

            Investigation saved = investigationRepository.save(investigation);
            return ResponseEntity.ok(saved);

        } catch (Exception e) {
            logger.error("Error assigning alert {}: {}", alertId, e.getMessage());
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }

    /**
     * Update investigation status.
     * PATCH /api/v1/alerts/{alertId}/status
     * Body: {"status": "IN_PROGRESS"}
     */
    @PatchMapping("/{alertId}/status")
    public ResponseEntity<?> updateStatus(@PathVariable("alertId") Long alertId,
                                         @RequestBody Map<String, String> request) {
        try {
            java.util.Optional<Investigation> existing = investigationRepository.findByAlertId(alertId);

            if (existing.isEmpty()) {
                return ResponseEntity.status(404).body("Investigation not found for alert " + alertId);
            }

            String status = request.get("status");
            if (status == null || status.isEmpty()) {
                return ResponseEntity.badRequest().body("status is required");
            }

            Investigation investigation = existing.get();
            investigation.setStatus(status);
            logger.info("Updating alert {} status to {}", alertId, status);

            Investigation saved = investigationRepository.save(investigation);
            return ResponseEntity.ok(saved);

        } catch (Exception e) {
            logger.error("Error updating status for alert {}: {}", alertId, e.getMessage());
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }

    /**
     * Add notes to an investigation.
     * POST /api/v1/alerts/{alertId}/notes
     * Body: {"note": "False positive - test environment"}
     */
    @PostMapping("/{alertId}/notes")
    public ResponseEntity<?> addNotes(@PathVariable("alertId") Long alertId,
                                     @RequestBody Map<String, String> request) {
        try {
            java.util.Optional<Investigation> existing = investigationRepository.findByAlertId(alertId);

            if (existing.isEmpty()) {
                return ResponseEntity.status(404).body("Investigation not found for alert " + alertId);
            }

            String note = request.get("note");
            if (note == null || note.isEmpty()) {
                return ResponseEntity.badRequest().body("note is required");
            }

            Investigation investigation = existing.get();
            
            // Append note with timestamp
            String timestamp = java.time.OffsetDateTime.now().toString();
            String existingNotes = investigation.getNotes();
            String newNotes = (existingNotes != null && !existingNotes.isEmpty()) 
                ? existingNotes + "\n\n[" + timestamp + "] " + note
                : "[" + timestamp + "] " + note;
            
            investigation.setNotes(newNotes);
            logger.info("Adding note to alert {}", alertId);

            Investigation saved = investigationRepository.save(investigation);
            return ResponseEntity.ok(saved);

        } catch (Exception e) {
            logger.error("Error adding notes for alert {}: {}", alertId, e.getMessage());
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }
}
