package com.siem.server.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class NormalizationService {
    private static final Pattern SSH_AUTH_PATTERN = Pattern.compile(
            ".*sshd\\[\\d+\\]: Failed password for (\\w+) from ([\\d.]+) port.*");
    private final ObjectMapper objectMapper = new ObjectMapper();

    public Map<String, Object> parse(String logType, String rawContent) {
        if ("LINUX_AUTH".equalsIgnoreCase(logType)) {
            Matcher m = SSH_AUTH_PATTERN.matcher(rawContent);
            if (m.matches()) {
                Map<String, Object> map = new HashMap<>();
                map.put("user", m.group(1));
                map.put("ip", m.group(2));
                return map;
            }
        }
        return new HashMap<>();
    }

    public String toJson(Map<String, Object> map) {
        try {
            return objectMapper.writeValueAsString(map);
        } catch (JsonProcessingException e) {
            return "{}";
        }
    }
}