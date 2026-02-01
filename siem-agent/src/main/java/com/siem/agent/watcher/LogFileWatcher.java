package com.siem.agent.watcher;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.function.Consumer;

public class LogFileWatcher {
    private final String filePath;
    private final Consumer<String> lineCallback;
    private RandomAccessFile randomAccessFile;
    private long lastFileSize = 0;

    public LogFileWatcher(String filePath, Consumer<String> lineCallback) {
        this.filePath = filePath;
        this.lineCallback = lineCallback;
    }

    public void watch() throws IOException {
        File file = new File(filePath);
        if (!file.exists()) {
            System.err.println("Log file does not exist: " + filePath);
            return;
        }

        try {
            long currentSize = file.length();
            
            if (randomAccessFile == null) {
                randomAccessFile = new RandomAccessFile(file, "r");
                System.out.println("Opened log file: " + filePath + " (size: " + currentSize + ")");
                lastFileSize = currentSize;
            }

            // If file grew, there's new content to read
            if (currentSize > lastFileSize) {
                System.out.println("[DEBUG] File grew from " + lastFileSize + " to " + currentSize);
                // Seek to where we left off
                randomAccessFile.seek(lastFileSize);
                
                String line;
                while ((line = randomAccessFile.readLine()) != null) {
                    if (line.trim().length() > 0) {
                        lineCallback.accept(line);
                    }
                }
                lastFileSize = randomAccessFile.getFilePointer();
            } else if (currentSize < lastFileSize) {
                // File was truncated, start from beginning
                System.out.println("[DEBUG] File was truncated, restarting from beginning");
                randomAccessFile.seek(0);
                lastFileSize = 0;
                
                String line;
                while ((line = randomAccessFile.readLine()) != null) {
                    if (line.trim().length() > 0) {
                        lineCallback.accept(line);
                    }
                }
                lastFileSize = randomAccessFile.getFilePointer();
            }
        } catch (Exception e) {
            System.err.println("Error in watch: " + e.getMessage());
            e.printStackTrace();
        }
    }

    public void tailWatch(long pollIntervalMs) throws InterruptedException, IOException {
        File file = new File(filePath);
        if (!file.exists()) {
            System.err.println("Log file does not exist: " + filePath);
            return;
        }

        System.out.println("Starting tail watch, polling every " + pollIntervalMs + "ms");
        
        int pollCount = 0;
        while (true) {
            try {
                watch();
            } catch (IOException e) {
                System.err.println("IOException during watch: " + e.getMessage());
                if (randomAccessFile != null) {
                    try {
                        randomAccessFile.close();
                    } catch (Exception e2) {
                        // ignore
                    }
                    randomAccessFile = null;
                    lastFileSize = 0;
                }
            }
            pollCount++;
            if (pollCount % 10 == 0) {
                System.out.println("[POLL] Check #" + pollCount);
            }
            Thread.sleep(pollIntervalMs);
        }
    }

    public void close() throws IOException {
        if (randomAccessFile != null) {
            randomAccessFile.close();
        }
    }
}
