package com.siem.server.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "log_sources")
public class LogSource {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "source_ip", nullable = false, unique = true, length = 50)
    private String sourceIp;

    @Column(name = "hostname")
    private String hostname;

    @Column(name = "status")
    private String status = "ONLINE";

    @Column(name = "last_seen")
    private Instant lastSeen = Instant.now();

    @Column(name = "created_at")
    private Instant createdAt = Instant.now();

    public LogSource() {}

    public LogSource(String sourceIp, String hostname) {
        this.sourceIp = sourceIp;
        this.hostname = hostname;
        this.status = "ONLINE";
        this.lastSeen = Instant.now();
        this.createdAt = Instant.now();
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public void setSourceIp(String sourceIp) {
        this.sourceIp = sourceIp;
    }

    public String getHostname() {
        return hostname;
    }

    public void setHostname(String hostname) {
        this.hostname = hostname;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public Instant getLastSeen() {
        return lastSeen;
    }

    public void setLastSeen(Instant lastSeen) {
        this.lastSeen = lastSeen;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }
}
