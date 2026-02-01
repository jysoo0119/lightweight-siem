package com.siem.server.repository;

import com.siem.server.model.LogEntry;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

@Repository
public interface LogEntryRepository extends JpaRepository<LogEntry, Long> {

    /**
     * Simple test: Get all WEB_ACCESS logs
     */
    @Query(value = "SELECT * FROM logs WHERE log_type = 'WEB_ACCESS' ORDER BY timestamp DESC LIMIT 50", nativeQuery = true)
    List<LogEntry> findAllWebAccessLogs();

    /**
     * Deep forensic search using JSONB path queries and filters.
     * Uses PostgreSQL JSONB functions for flexible JSON searching.
     */
    @Query(value = "SELECT * FROM logs WHERE (:logType IS NULL OR log_type = :logType) AND " +
            "(:sourceIp IS NULL OR source_ip = :sourceIp) AND " +
            "(:startTime IS NULL OR timestamp >= CAST(:startTime AS TIMESTAMP)) AND " +
            "(:endTime IS NULL OR timestamp <= CAST(:endTime AS TIMESTAMP)) AND " +
            "(:jsonFilterLike IS NULL OR normalized_fields @> CAST(:jsonFilterLike AS jsonb)) " +
            "ORDER BY timestamp DESC LIMIT 100",
            nativeQuery = true)
    List<LogEntry> deepSearch(
            @Param("logType") String logType,
            @Param("sourceIp") String sourceIp,
            @Param("startTime") String startTime,
            @Param("endTime") String endTime,
            @Param("jsonFilterLike") String jsonFilterLike
    );
}
