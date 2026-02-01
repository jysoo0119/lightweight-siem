package com.siem.server.dto;

import java.time.OffsetDateTime;

public class AlertDetailResponse {
    private Long alertId;
    private Long ruleId;
    private String ruleName;
    private String ruleSeverity;
    private Long logId;
    private String logSourceIp;
    private String logRawContent;
    private String alertSeverity;
    private String alertStatus;
    private OffsetDateTime createdAt;

    public AlertDetailResponse(Long alertId, Long ruleId, String ruleName, String ruleSeverity,
                               Long logId, String logSourceIp, String logRawContent,
                               String alertSeverity, String alertStatus, OffsetDateTime createdAt) {
        this.alertId = alertId;
        this.ruleId = ruleId;
        this.ruleName = ruleName;
        this.ruleSeverity = ruleSeverity;
        this.logId = logId;
        this.logSourceIp = logSourceIp;
        this.logRawContent = logRawContent;
        this.alertSeverity = alertSeverity;
        this.alertStatus = alertStatus;
        this.createdAt = createdAt;
    }

    public Long getAlertId() { return alertId; }
    public Long getRuleId() { return ruleId; }
    public String getRuleName() { return ruleName; }
    public String getRuleSeverity() { return ruleSeverity; }
    public Long getLogId() { return logId; }
    public String getLogSourceIp() { return logSourceIp; }
    public String getLogRawContent() { return logRawContent; }
    public String getAlertSeverity() { return alertSeverity; }
    public String getAlertStatus() { return alertStatus; }
    public OffsetDateTime getCreatedAt() { return createdAt; }
}
