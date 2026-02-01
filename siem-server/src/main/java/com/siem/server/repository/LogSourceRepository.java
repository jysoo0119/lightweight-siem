package com.siem.server.repository;

import com.siem.server.model.LogSource;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface LogSourceRepository extends JpaRepository<LogSource, Long> {
    Optional<LogSource> findBySourceIp(String sourceIp);
}
