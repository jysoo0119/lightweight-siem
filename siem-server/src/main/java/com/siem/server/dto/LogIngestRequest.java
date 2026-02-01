package com.siem.server.dto;

public class LogIngestRequest {
    private String sourceIp;
    private String hostName;
    private String logType;
    private String rawContent;
    private String rawMessage;

    public LogIngestRequest() {
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public void setSourceIp(String sourceIp) {
        this.sourceIp = sourceIp;
    }

    public String getHostName() {
        return hostName;
    }

    public void setHostName(String hostName) {
        this.hostName = hostName;
    }

    public String getLogType() {
        return logType;
    }

    public void setLogType(String logType) {
        this.logType = logType;
    }

    public String getRawContent() {
        return rawContent != null ? rawContent : rawMessage;
    }

    public void setRawContent(String rawContent) {
        this.rawContent = rawContent;
    }

    public String getRawMessage() {
        return rawMessage != null ? rawMessage : rawContent;
    }

    public void setRawMessage(String rawMessage) {
        this.rawMessage = rawMessage;
    }
}
