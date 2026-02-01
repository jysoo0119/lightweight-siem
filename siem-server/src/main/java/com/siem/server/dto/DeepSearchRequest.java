package com.siem.server.dto;

import lombok.Data;
import java.time.Instant;

/**
 * Request DTO for deep forensic search in logs.
 * Supports JSON path queries and time-range filtering.
 */
@Data
public class DeepSearchRequest {
    
    /**
     * JSON path to search within normalized_fields (e.g., "process", "event_id")
     * If null, searches across entire JSONB column
     */
    private String jsonPath;
    
    /**
     * Value to match at the specified JSON path
     */
    private String value;
    
    /**
     * Start of time range (inclusive)
     */
    private Instant startTime;
    
    /**
     * End of time range (inclusive)
     */
    private Instant endTime;
    
    /**
     * Filter by log type (e.g., "syslog", "windows", "apache")
     * If null, searches all log types
     */
    private String logType;
    
    /**
     * Source IP filter
     */
    private String sourceIp;
}
