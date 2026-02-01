package com.siem.server.parser;

import org.json.JSONObject;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parser for Apache/Nginx Common Log Format (CLF) and Combined Log Format
 * Example CLF: 127.0.0.1 - - [04/Dec/2025:15:30:00 +0800] "GET /index.html HTTP/1.1" 200 1234
 * Example Combined: 127.0.0.1 - - [04/Dec/2025:15:30:00 +0800] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
 */
public class WebAccessParser implements LogParser {

    // Pattern for Combined Log Format (includes user agent)
    private static final Pattern COMBINED_PATTERN = Pattern.compile(
        "^([\\w:.]+)\\s+" +                                    // IP address (IPv4 or IPv6)
        "([\\w.-]+)\\s+" +                                     // client identity
        "([\\w.-]+)\\s+" +                                     // user
        "\\[([^\\]]+)\\]\\s+" +                               // timestamp
        "\"(\\w+)\\s+([^\\s]+)\\s+HTTP/[\\d.]+\"\\s+" +      // method, resource, protocol
        "(\\d+)\\s+" +                                         // status code
        "(\\d+|-)\\s*" +                                       // bytes sent
        "\"([^\"]*)\"\\s*" +                                   // referer
        "\"([^\"]*)\"" +                                       // user agent
        ".*$"
    );

    // Pattern for Common Log Format (no user agent)
    private static final Pattern CLF_PATTERN = Pattern.compile(
        "^([\\w:.]+)\\s+" +                                    // IP address (IPv4 or IPv6)
        "([\\w.-]+)\\s+" +                                     // client identity
        "([\\w.-]+)\\s+" +                                     // user
        "\\[([^\\]]+)\\]\\s+" +                               // timestamp
        "\"(\\w+)\\s+([^\\s]+)\\s+HTTP/[\\d.]+\"\\s+" +      // method, resource, protocol
        "(\\d+)\\s+" +                                         // status code
        "(\\d+|-)" +                                           // bytes sent
        ".*$"
    );

    @Override
    public JSONObject parse(String raw) {
        JSONObject result = new JSONObject();
        
        if (raw == null || raw.trim().isEmpty()) {
            return result;
        }

        String line = raw.trim();
        
        // Try Combined Log Format first
        Matcher combinedMatcher = COMBINED_PATTERN.matcher(line);
        if (combinedMatcher.matches()) {
            result.put("client_ip", combinedMatcher.group(1));
            result.put("timestamp", combinedMatcher.group(4));
            result.put("method", combinedMatcher.group(5));
            result.put("resource", combinedMatcher.group(6));
            result.put("response_code", Integer.parseInt(combinedMatcher.group(7)));
            
            String bytes = combinedMatcher.group(8);
            if (!bytes.equals("-")) {
                result.put("bytes_sent", Integer.parseInt(bytes));
            }
            
            String referer = combinedMatcher.group(9);
            if (referer != null && !referer.equals("-")) {
                result.put("referer", referer);
            }
            
            String userAgent = combinedMatcher.group(10);
            if (userAgent != null && !userAgent.isEmpty()) {
                result.put("user_agent", userAgent);
            }
            
            return result;
        }
        
        // Try Common Log Format
        Matcher clfMatcher = CLF_PATTERN.matcher(line);
        if (clfMatcher.matches()) {
            result.put("client_ip", clfMatcher.group(1));
            result.put("timestamp", clfMatcher.group(4));
            result.put("method", clfMatcher.group(5));
            result.put("resource", clfMatcher.group(6));
            result.put("response_code", Integer.parseInt(clfMatcher.group(7)));
            
            String bytes = clfMatcher.group(8);
            if (!bytes.equals("-")) {
                result.put("bytes_sent", Integer.parseInt(bytes));
            }
        }

        return result;
    }
}
