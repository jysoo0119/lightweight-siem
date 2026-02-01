package com.siem.server.parser;

import org.json.JSONObject;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parser for Linux syslog format (RFC 3164)
 * Example: Dec  4 10:30:15 webserver sshd[1234]: User login from 192.168.1.1
 */
public class SyslogParser implements LogParser {

    // Pattern: <Timestamp> <Hostname> <Process>[<PID>]: <Message>
    private static final Pattern SYSLOG_PATTERN = Pattern.compile(
        "^(\\w+\\s+\\d+\\s+\\d+:\\d+:\\d+)\\s+" +  // timestamp
        "([\\w.-]+)\\s+" +                          // hostname
        "([\\w.-]+)\\[?(\\d+)?\\]?:\\s+" +         // process[pid]:
        "(.*)$"                                     // message
    );

    @Override
    public JSONObject parse(String raw) {
        JSONObject result = new JSONObject();
        
        if (raw == null || raw.trim().isEmpty()) {
            return result;
        }

        Matcher matcher = SYSLOG_PATTERN.matcher(raw.trim());
        if (matcher.matches()) {
            result.put("timestamp", matcher.group(1));
            result.put("hostname", matcher.group(2));
            result.put("process", matcher.group(3));
            
            String pid = matcher.group(4);
            if (pid != null && !pid.isEmpty()) {
                result.put("pid", pid);
            }
            
            result.put("message", matcher.group(5));
        }

        return result;
    }
}
