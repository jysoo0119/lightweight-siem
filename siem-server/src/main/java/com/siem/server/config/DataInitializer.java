package com.siem.server.config;

import com.siem.server.model.CorrelationRule;
import com.siem.server.repository.CorrelationRuleRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

@Component
public class DataInitializer implements CommandLineRunner {

    private final CorrelationRuleRepository ruleRepository;

    public DataInitializer(CorrelationRuleRepository ruleRepository) {
        this.ruleRepository = ruleRepository;
    }

    @Override
    public void run(String... args) throws Exception {
        // Only seed if no rules exist
        if (ruleRepository.count() == 0) {
            ruleRepository.save(new CorrelationRule("Root Login Attempt", ".*Failed password for root.*", "CRITICAL", "Detects failed login attempts for root user"));
            ruleRepository.save(new CorrelationRule("Brute Force Detection", ".*Failed password for admin.*", "HIGH", "Detects failed login attempts for admin user"));
            ruleRepository.save(new CorrelationRule("Suspicious User Login", ".*Failed password for testuser.*", "MEDIUM", "Detects failed login attempts for test accounts"));
            System.out.println("[INFO] Seeded 3 correlation rules");
        }
    }
}
