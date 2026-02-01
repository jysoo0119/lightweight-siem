package com.siem.agent.collector;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.siem.agent.sender.LogSender;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * WindowsLogCollector: Collects Windows Security logs via PowerShell.
 * Runs every 10 seconds to fetch new events from the Security event log.
 * Sends collected logs to the SIEM backend via LogSender.
 */
public class WindowsLogCollector implements Runnable {
    
    private final LogSender logSender;
    private final ObjectMapper objectMapper;
    private long lastEventId = 0;
    
    public WindowsLogCollector(LogSender logSender) {
        this.logSender = logSender;
        this.objectMapper = new ObjectMapper();
    }

    /**
     * Run method executed every 10 seconds.
     * Fetches latest events from Windows Security log and sends to backend.
     */
    @Override
    public void run() {
        try {
            System.out.println("[WindowsLogCollector] Fetching Windows Application logs...");
            
            // PowerShell command to get latest Application events
            String psCommand = "powershell.exe -Command \"Get-WinEvent -LogName Application -MaxEvents 10 | ConvertTo-Json\"";
            
            ProcessBuilder pb = new ProcessBuilder("cmd.exe", "/c", psCommand);
            Process process = pb.start();
            
            // Read PowerShell output
            BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
            StringBuilder output = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
            
            // Read error stream
            BufferedReader errReader = new BufferedReader(new InputStreamReader(process.getErrorStream()));
            StringBuilder error = new StringBuilder();
            while ((line = errReader.readLine()) != null) {
                error.append(line).append("\n");
            }
            
            int exitCode = process.waitFor();
            if (exitCode != 0) {
                System.err.println("[WindowsLogCollector] PowerShell exited with code " + exitCode);
                if (error.length() > 0) {
                    System.err.println("[WindowsLogCollector] Error: " + error.toString());
                }
                return;
            }
            
            String jsonOutput = output.toString().trim();
            if (jsonOutput.isEmpty()) {
                System.out.println("[WindowsLogCollector] No new events");
                return;
            }
            
            // Parse JSON and process each event
            try {
                JsonNode events = objectMapper.readTree(jsonOutput);
                
                // Handle both array and single object responses
                if (events.isArray()) {
                    for (JsonNode event : events) {
                        processEvent(event);
                    }
                } else if (events.isObject()) {
                    processEvent(events);
                }
            } catch (Exception e) {
                System.err.println("[WindowsLogCollector] Failed to parse JSON: " + e.getMessage());
            }
            
        } catch (Exception e) {
            System.err.println("[WindowsLogCollector] Error: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * Process individual Windows event and send to backend.
     */
    private void processEvent(JsonNode event) {
        try {
            // Extract key fields from Windows event
            long eventId = event.has("Id") ? event.get("Id").asLong() : 0;
            
            // Skip if we've already processed this event
            if (eventId <= lastEventId) {
                return;
            }
            lastEventId = eventId;
            
            String eventType = event.has("ProviderName") ? event.get("ProviderName").asText() : "Unknown";
            String message = event.has("Message") ? event.get("Message").asText() : "";
            String timeCreated = event.has("TimeCreated") ? event.get("TimeCreated").asText() : "";
            
            // Format as log line for backend
            String rawLog = String.format(
                "[%s] EventID=%d ProviderName=%s Message=%s",
                timeCreated, eventId, eventType, message
            );
            
            System.out.println("[WindowsLogCollector] Processing event " + eventId + ": " + eventType);
            
            // Send to backend
            logSender.sendLog(rawLog);
            
        } catch (Exception e) {
            System.err.println("[WindowsLogCollector] Error processing event: " + e.getMessage());
        }
    }
    
    /**
     * Start the collector in a background thread, running every 10 seconds.
     */
    public void start() {
        ScheduledExecutorService scheduler = Executors.newScheduledThreadPool(1);
        scheduler.scheduleAtFixedRate(this, 0, 10, TimeUnit.SECONDS);
        System.out.println("[WindowsLogCollector] Started. Running every 10 seconds.");
    }
    
    /**
     * Main entry point for testing.
     */
    public static void main(String[] args) {
        String serverUrl = args.length > 0 ? args[0] : "http://localhost:8080";
        LogSender sender = new LogSender(serverUrl);
        WindowsLogCollector collector = new WindowsLogCollector(sender);
        collector.start();
        
        // Keep running
        try {
            Thread.currentThread().join();
        } catch (InterruptedException e) {
            System.out.println("[WindowsLogCollector] Interrupted");
        }
    }
}
