package com.siem.agent.sender;

import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.http.io.entity.EntityUtils;

import com.fasterxml.jackson.databind.ObjectMapper;

public class LogSender {
    private final String serverUrl;
    private final ObjectMapper objectMapper;
    private final CloseableHttpClient httpClient;

    public LogSender(String serverUrl) {
        this.serverUrl = serverUrl;
        this.objectMapper = new ObjectMapper();
        this.httpClient = HttpClients.createDefault();
    }

    public void sendLog(String rawLogLine) {
        try {
            String logType = determineLogType(rawLogLine);
            
            java.util.Map<String, String> payload = new java.util.HashMap<>();
            payload.put("sourceIp", "127.0.0.1");
            payload.put("hostName", "agent-host");
            payload.put("logType", logType);
            payload.put("rawContent", rawLogLine);

            String jsonPayload = objectMapper.writeValueAsString(payload);

            HttpPost post = new HttpPost(serverUrl + "/api/v1/logs");
            post.setEntity(new StringEntity(jsonPayload, ContentType.APPLICATION_JSON));

            httpClient.execute(post, response -> {
                int statusCode = response.getCode();
                System.out.println("[HTTP] POST /api/v1/logs returned " + statusCode);
                if (statusCode >= 400) {
                    String body = EntityUtils.toString(response.getEntity());
                    System.err.println("[HTTP_ERROR] " + body);
                }
                return null;
            });

        } catch (Exception e) {
            System.err.println("[ERROR] Failed to send log: " + e.getMessage());
        }
    }

    private String determineLogType(String logLine) {
        if (logLine.contains("sshd")) {
            return "LINUX_AUTH";
        }
        if (logLine.contains("EventID") || logLine.contains("ProviderName")) {
            return "WINDOWS_EVENT";
        }
        // Check for Apache/Nginx access log format (IPv4 or IPv6)
        if (logLine.matches("^.*\\s+\\[.*\\]\\s+\"(GET|POST|PUT|DELETE|HEAD|OPTIONS)\\s+.*HTTP/\\d\\.\\d\"\\s+\\d{3}\\s+.*")) {
            return "WEB_ACCESS";
        }
        return "GENERIC";
    }

    public void close() throws Exception {
        if (httpClient != null) {
            httpClient.close();
        }
    }
}
