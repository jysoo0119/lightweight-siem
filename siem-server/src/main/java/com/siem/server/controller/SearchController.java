package com.siem.server.controller;

import com.siem.server.dto.DeepSearchRequest;
import com.siem.server.model.LogEntry;
import com.siem.server.repository.LogEntryRepository;
import org.json.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * REST controller for deep forensic search in logs.
 * Supports JSON path queries, time-range filtering, and multi-field search.
 */
@RestController
@RequestMapping("/api/v1/logs")
public class SearchController {

    private static final Logger logger = LoggerFactory.getLogger(SearchController.class);

    private final LogEntryRepository logEntryRepository;

    public SearchController(LogEntryRepository logEntryRepository) {
        this.logEntryRepository = logEntryRepository;
    }

    /**
     * Deep search endpoint using JSONB path queries.
     * Example request:
     * {
     *   "jsonPath": "process",
     *   "value": "sshd",
     *   "startTime": "2025-12-04T00:00:00Z",
     *   "endTime": "2025-12-04T23:59:59Z",
     *   "logType": "syslog"
     * }
     */
    @PostMapping("/search")
    public ResponseEntity<?> deepSearch(@RequestBody DeepSearchRequest request) {
        try {
            logger.info("Deep search request: jsonPath={}, value={}, logType={}", 
                    request.getJsonPath(), request.getValue(), request.getLogType());

            // Build JSON filter as a proper JSON object for @> operator
            String jsonFilterLike = null;
            
            if (request.getJsonPath() != null && request.getValue() != null) {
                // Build JSON like: {"response_code": 200}
                jsonFilterLike = "{\"" + request.getJsonPath() + "\": " + request.getValue() + "}";
            }

            // Convert Instant to ISO-8601 strings for native query
            String startTimeStr = request.getStartTime() != null ? request.getStartTime().toString() : null;
            String endTimeStr = request.getEndTime() != null ? request.getEndTime().toString() : null;

            List<LogEntry> results = logEntryRepository.deepSearch(
                    request.getLogType(),
                    request.getSourceIp(),
                    startTimeStr,
                    endTimeStr,
                    jsonFilterLike
            );

            logger.info("Deep search returned {} results", results.size());
            return ResponseEntity.ok(results);

        } catch (Exception e) {
            logger.error("Error during deep search", e);
            return ResponseEntity.status(500).body("Search error: " + e.getMessage());
        }
    }

    /**
     * CSV export endpoint for forensic data extraction (FR-16).
     * Accepts same filters as deepSearch() but returns CSV format.
     */
    @PostMapping("/search/export")
    public ResponseEntity<String> exportSearchResults(@RequestBody DeepSearchRequest request) {
        try {
            logger.info("CSV export request: jsonPath={}, value={}, logType={}", 
                    request.getJsonPath(), request.getValue(), request.getLogType());

            // Build JSON filter as a proper JSON object for @> operator
            String jsonFilterLike = null;
            
            if (request.getJsonPath() != null && request.getValue() != null) {
                // Build JSON like: {"response_code": 200}
                jsonFilterLike = "{\"" + request.getJsonPath() + "\": " + request.getValue() + "}";
            }

            // Convert Instant to ISO-8601 strings
            String startTimeStr = request.getStartTime() != null ? request.getStartTime().toString() : null;
            String endTimeStr = request.getEndTime() != null ? request.getEndTime().toString() : null;

            List<LogEntry> results = logEntryRepository.deepSearch(
                    request.getLogType(),
                    request.getSourceIp(),
                    startTimeStr,
                    endTimeStr,
                    jsonFilterLike
            );

            // Build CSV content
            StringBuilder csv = new StringBuilder();
            csv.append("id,timestamp,source_ip,log_type,raw_message,normalized_fields\n");
            
            for (LogEntry log : results) {
                csv.append(log.getId()).append(",");
                csv.append(log.getTimestamp() != null ? log.getTimestamp().toString() : "").append(",");
                csv.append(escapeCsv(log.getSourceIp())).append(",");
                csv.append(escapeCsv(log.getLogType())).append(",");
                csv.append(escapeCsv(log.getRawMessage())).append(",");
                csv.append(escapeCsv(log.getNormalizedFields())).append("\n");
            }

            logger.info("CSV export generated {} rows", results.size());
            
            return ResponseEntity.ok()
                    .header("Content-Type", "text/csv")
                    .header("Content-Disposition", "attachment; filename=\"search-export.csv\"")
                    .body(csv.toString());

        } catch (Exception e) {
            logger.error("Error during CSV export", e);
            return ResponseEntity.status(500).body("Export error: " + e.getMessage());
        }
    }

    private String escapeCsv(String value) {
        if (value == null) {
            return "";
        }
        // Escape quotes and wrap in quotes if contains comma, quote, or newline
        if (value.contains(",") || value.contains("\"") || value.contains("\n")) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }

    /**
     * Debug endpoint to test basic queries
     */
    @GetMapping("/debug/web-access-all")
    public ResponseEntity<?> debugGetAllWebAccess() {
        try {
            List<LogEntry> logs = logEntryRepository.findAllWebAccessLogs();
            logger.info("Found {} WEB_ACCESS logs", logs.size());
            if (!logs.isEmpty()) {
                logger.info("First log ID {}: {}", logs.get(0).getId(), logs.get(0).getNormalizedFields());
            }
            return ResponseEntity.ok(logs);
        } catch (Exception e) {
            logger.error("Debug error", e);
            return ResponseEntity.status(500).body("Error: " + e.getMessage());
        }
    }
}
