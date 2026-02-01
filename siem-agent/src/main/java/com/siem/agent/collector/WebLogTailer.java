package com.siem.agent.collector;

import com.siem.agent.sender.LogSender;
import com.siem.agent.watcher.LogFileWatcher;

/**
 * WebLogTailer: Tails web server access logs and sends them to SIEM backend.
 * Uses LogFileWatcher to monitor for new log lines in Apache Common Log Format.
 * Runs continuously, polling the access.log file every 2 seconds.
 */
public class WebLogTailer {
    
    private final LogSender logSender;
    private final String logFilePath;
    
    public WebLogTailer(LogSender logSender, String logFilePath) {
        this.logSender = logSender;
        this.logFilePath = logFilePath;
    }

    /**
     * Start tailing the web access log file.
     * New lines are sent to the backend as they appear.
     */
    public void start() {
        try {
            System.out.println("[WebLogTailer] Started. Monitoring: " + logFilePath);
            
            LogFileWatcher watcher = new LogFileWatcher(logFilePath, line -> {
                System.out.println("[WebLogTailer] Processing log: " + line);
                logSender.sendLog(line);
            });
            
            // Poll every 2 seconds
            watcher.tailWatch(2000);
            
        } catch (Exception e) {
            System.err.println("[WebLogTailer] Error: " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * Main entry point for testing.
     * Args: [serverUrl] [logFilePath]
     * Example: http://localhost:8080 C:\path\to\access.log
     */
    public static void main(String[] args) {
        String serverUrl = args.length > 0 ? args[0] : "http://localhost:8080";
        String logFilePath = args.length > 1 ? args[1] : "access.log";
        
        LogSender sender = new LogSender(serverUrl);
        WebLogTailer tailer = new WebLogTailer(sender, logFilePath);
        tailer.start();
    }
}
