package com.siem.server.parser;

import org.springframework.stereotype.Component;

/**
 * Factory for selecting appropriate parser based on log type.
 */
@Component
public class ParserFactory {
    
    /**
     * Get parser for the specified log type.
     * 
     * @param logType The type of log (e.g., "syslog", "windows", "web")
     * @return LogParser instance, or null if no parser exists for this type
     */
    public LogParser getParser(String logType) {
        if (logType == null) {
            return null;
        }
        
        switch (logType.toLowerCase()) {
            case "syslog":
            case "linux":
                return new SyslogParser();
            case "windows":
            case "windows_event":
                return new WindowsEventParser();
            case "web":
            case "web_access":
            case "apache":
            case "nginx":
                return new WebAccessParser();
            default:
                return null;
        }
    }
}
