package com.siem.server.controller;

import com.siem.server.dto.LogIngestRequest;
import com.siem.server.model.LogEntry;
import com.siem.server.model.LogSource;
import com.siem.server.repository.LogEntryRepository;
import com.siem.server.repository.LogSourceRepository;
import com.siem.server.service.CorrelationEngine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.net.URI;
import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class IngestionController {

    private static final Logger logger = LoggerFactory.getLogger(IngestionController.class);

    private final LogEntryRepository logEntryRepository;
    private final LogSourceRepository logSourceRepository;
    private final com.siem.server.parser.ParserFactory parserFactory;
    private final CorrelationEngine correlationEngine;

    public IngestionController(LogEntryRepository logEntryRepository,
                               LogSourceRepository logSourceRepository,
                               com.siem.server.parser.ParserFactory parserFactory,
                               CorrelationEngine correlationEngine) {
        this.logEntryRepository = logEntryRepository;
        this.logSourceRepository = logSourceRepository;
        this.parserFactory = parserFactory;
        this.correlationEngine = correlationEngine;
    }

    @PostMapping("/logs")
    public ResponseEntity<?> ingestLog(@RequestBody com.siem.server.dto.LogIngestRequest req) {
        try {
            logger.info("Received log from {} ({})", req.getHostName(), req.getSourceIp());

            // Update log source health tracking (UPSERT)
            updateLogSourceHealth(req.getSourceIp(), req.getHostName());

            LogEntry entry = new LogEntry();
            // Clean null bytes from all string inputs
            entry.setSourceIp(cleanString(req.getSourceIp()));
            entry.setHostName(cleanString(req.getHostName()));
            entry.setLogType(cleanString(req.getLogType()));
            entry.setRawMessage(cleanString(req.getRawContent()));
            
            // Use ParserFactory to parse log based on type
            com.siem.server.parser.LogParser parser = parserFactory.getParser(req.getLogType());
            String jsonStr = "{}";
            if (parser != null) {
                org.json.JSONObject parsed = parser.parse(req.getRawContent());
                jsonStr = parsed.toString();
            }
            // Clean null bytes that might cause UTF-8 encoding issues
            jsonStr = cleanString(jsonStr);
            entry.setNormalizedFields(jsonStr);

            LogEntry saved = logEntryRepository.save(entry);

            // Analyze log against correlation rules
            correlationEngine.analyze(saved);

            URI location = URI.create(String.format("/api/v1/logs/%d", saved.getId()));
            return ResponseEntity.created(location).body(saved.getId());
        } catch (Exception e) {
            logger.error("Error ingesting log", e);
            return ResponseEntity.status(500).body("Error: " + e.getMessage() + "\n" + e.getCause());
        }
    }

    private String cleanString(String input) {
        if (input == null) {
            return null;
        }
        return input.replaceAll("\u0000", "").replaceAll("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f]", "");
    }

    private void updateLogSourceHealth(String sourceIp, String hostname) {
        if (sourceIp == null) {
            return;
        }
        
        LogSource source = logSourceRepository.findBySourceIp(sourceIp)
            .orElse(new LogSource(sourceIp, hostname));
        
        source.setLastSeen(Instant.now());
        source.setStatus("ONLINE");
        if (hostname != null && source.getHostname() == null) {
            source.setHostname(hostname);
        }
        
        logSourceRepository.save(source);
        logger.debug("Updated log source health: {} status={}", sourceIp, source.getStatus());
    }
}
