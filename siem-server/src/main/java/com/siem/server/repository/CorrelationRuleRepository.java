package com.siem.server.repository;

import com.siem.server.model.CorrelationRule;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CorrelationRuleRepository extends JpaRepository<CorrelationRule, Long> {
}
