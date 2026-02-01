package com.siem.server.repository;

import com.siem.server.model.UserIpHistory;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface UserIpHistoryRepository extends JpaRepository<UserIpHistory, Long> {
    
    /**
     * Find existing user-IP association for geo anomaly detection.
     */
    Optional<UserIpHistory> findByUserNameAndIpAddress(String userName, String ipAddress);
}
