package com.siem.server.parser;

import org.json.JSONObject;

/**
 * Parser for Windows Event Log JSON format
 * Example: {"EventID":4624,"TaskCategory":"Logon","TimeCreated":"2024-12-04T10:30:00","Computer":"WIN-SERVER","Message":"An account was successfully logged on"}
 */
public class WindowsEventParser implements LogParser {

    @Override
    public JSONObject parse(String raw) {
        JSONObject result = new JSONObject();
        
        if (raw == null || raw.trim().isEmpty()) {
            return result;
        }

        try {
            JSONObject eventLog = new JSONObject(raw.trim());
            
            // Extract standard Windows Event Log fields
            if (eventLog.has("EventID")) {
                result.put("event_id", eventLog.get("EventID"));
            }
            if (eventLog.has("TaskCategory")) {
                result.put("task_category", eventLog.getString("TaskCategory"));
            }
            if (eventLog.has("TimeCreated")) {
                result.put("time_created", eventLog.getString("TimeCreated"));
            }
            if (eventLog.has("Computer")) {
                result.put("computer", eventLog.getString("Computer"));
            }
            if (eventLog.has("Message")) {
                result.put("message", eventLog.getString("Message"));
            }
            if (eventLog.has("Level")) {
                result.put("level", eventLog.get("Level"));
            }
            if (eventLog.has("Source")) {
                result.put("source", eventLog.getString("Source"));
            }

            // Extract username and IP when available so GEO anomaly can work
            if (eventLog.has("TargetUserName")) {
                result.put("user_name", eventLog.getString("TargetUserName"));
            }
            if (eventLog.has("IpAddress")) {
                result.put("ip_address", eventLog.getString("IpAddress"));
            }
            
        } catch (Exception e) {
            // If parsing fails, return empty result
            result.put("parse_error", e.getMessage());
        }

        return result;
    }
}
