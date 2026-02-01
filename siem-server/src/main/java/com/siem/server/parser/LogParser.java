package com.siem.server.parser;

import org.json.JSONObject;

/**
 * Interface for log parsers that extract structured data from raw log strings.
 */
public interface LogParser {
    /**
     * Parse a raw log string into a JSONObject containing extracted fields.
     * 
     * @param raw The raw log string
     * @return JSONObject with parsed fields, or empty object if parsing fails
     */
    JSONObject parse(String raw);
}
