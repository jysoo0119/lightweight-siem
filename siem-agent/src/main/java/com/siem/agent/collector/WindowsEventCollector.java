package com.siem.agent.collector;

import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.CloseableHttpResponse;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.core5.http.io.entity.StringEntity;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/**
 * Windows Event Log Collector
 * Reads Windows Security Event Log and sends to SIEM server
 * 
 * Usage: Run as Administrator
 * .\mvnw.ps1 exec:java '-Dexec.mainClass=com.siem.agent.collector.WindowsEventCollector'
 */
public class WindowsEventCollector {

    private static final String SERVER_URL = "http://localhost:8080";
    private static final String SOURCE_IP = getLocalIP();
    private static final String HOSTNAME = getHostname();

    public static void main(String[] args) throws Exception {
        System.out.println("Windows Event Log Collector starting...");
        System.out.println("Reading from: Security Event Log");
        System.out.println("Sending to: " + SERVER_URL);
        System.out.println("Press Ctrl+C to stop\n");

        while (true) {
            try {
                collectAndSendEvents();
                Thread.sleep(30000); // Poll every 30 seconds
            } catch (Exception e) {
                System.err.println("Error collecting events: " + e.getMessage());
                Thread.sleep(5000);
            }
        }
    }

    private static void collectAndSendEvents() throws Exception {
        // PowerShell command to get last 10 Security events in XML format
        String psCommand = "Get-WinEvent -LogName Security -MaxEvents 10 | ConvertTo-Xml -As String -Depth 3";
        
        ProcessBuilder pb = new ProcessBuilder(
            "powershell.exe",
            "-NoProfile",
            "-Command",
            psCommand
        );
        
        Process process = pb.start();
        BufferedReader reader = new BufferedReader(
            new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8)
        );
        
        StringBuilder xmlOutput = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            xmlOutput.append(line).append("\n");
        }
        
        int exitCode = process.waitFor();
        if (exitCode == 0 && xmlOutput.length() > 0) {
            sendToServer(xmlOutput.toString());
            System.out.println("[" + new java.util.Date() + "] Sent 10 Windows events");
        } else {
            System.err.println("PowerShell command failed with exit code: " + exitCode);
        }
    }

    private static void sendToServer(String eventXml) throws Exception {
        try (CloseableHttpClient httpClient = HttpClients.createDefault()) {
            HttpPost post = new HttpPost(SERVER_URL + "/api/v1/logs");
            
            String jsonBody = String.format(
                "{\"sourceIp\":\"%s\",\"hostName\":\"%s\",\"logType\":\"windows_event\",\"rawContent\":%s}",
                SOURCE_IP,
                HOSTNAME,
                escapeJson(eventXml)
            );
            
            post.setEntity(new StringEntity(jsonBody, StandardCharsets.UTF_8));
            post.setHeader("Content-Type", "application/json");
            
            try (CloseableHttpResponse response = httpClient.execute(post)) {
                int statusCode = response.getCode();
                if (statusCode == 201) {
                    System.out.println("✓ Event sent successfully");
                } else {
                    System.err.println("✗ Server returned: " + statusCode);
                }
            }
        }
    }

    private static String escapeJson(String str) {
        return "\"" + str
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t") + "\"";
    }

    private static String getLocalIP() {
        try {
            return java.net.InetAddress.getLocalHost().getHostAddress();
        } catch (Exception e) {
            return "127.0.0.1";
        }
    }

    private static String getHostname() {
        try {
            return java.net.InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return "localhost";
        }
    }
}
