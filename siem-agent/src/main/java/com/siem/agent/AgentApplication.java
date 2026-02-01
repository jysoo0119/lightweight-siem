package com.siem.agent;

import com.siem.agent.watcher.LogFileWatcher;
import com.siem.agent.sender.LogSender;

public class AgentApplication {
    public static void main(String[] args) {
        System.out.println("Agent Started");

        String logFile = "test-logs.txt";
        String serverUrl = "http://localhost:8080";
        
        LogSender logSender = new LogSender(serverUrl);
        
        LogFileWatcher watcher = new LogFileWatcher(logFile, line -> {
            System.out.println("[LOG] " + line);
            logSender.sendLog(line);
        });

        try {
            System.out.println("Watching file: " + logFile);
            watcher.tailWatch(1000);  // Poll every 1 second
        } catch (Exception e) {
            System.err.println("Agent error: " + e.getMessage());
            e.printStackTrace();
        } finally {
            try {
                watcher.close();
                logSender.close();
            } catch (Exception e) {
                e.printStackTrace();
            }
        }
    }
}
