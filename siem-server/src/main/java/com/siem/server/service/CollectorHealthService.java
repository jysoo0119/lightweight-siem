package com.siem.server.service;

import com.siem.server.repository.LogSourceRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Background service to monitor collector health.
 * Marks collectors as OFFLINE if they haven't sent logs in 10 minutes (FR-24).
 */
@Service
public class CollectorHealthService {

    private static final Logger logger = LoggerFactory.getLogger(CollectorHealthService.class);
    private static final int OFFLINE_THRESHOLD_MINUTES = 10;

    private final LogSourceRepository logSourceRepository;

    public CollectorHealthService(LogSourceRepository logSourceRepository) {
        this.logSourceRepository = logSourceRepository;
    }

    /**
     * Runs every minute to check for inactive collectors.
     * Updates status to OFFLINE if last_seen > 10 minutes ago.
     */
    @Scheduled(fixedRate = 60000) // Every 60 seconds
    @Transactional
    public void checkCollectorHealth() {
        try {
            Instant threshold = Instant.now().minus(OFFLINE_THRESHOLD_MINUTES, ChronoUnit.MINUTES);
            
            // Find all sources that are currently ONLINE but haven't reported recently
            java.util.List<com.siem.server.model.LogSource> sources = logSourceRepository.findAll();
            int offlineCount = 0;
            
            for (com.siem.server.model.LogSource source : sources) {
                if ("ONLINE".equals(source.getStatus()) && 
                    source.getLastSeen() != null && 
                    source.getLastSeen().isBefore(threshold)) {
                    
                    source.setStatus("OFFLINE");
                    logSourceRepository.save(source);
                    offlineCount++;
                    logger.warn("Collector {} marked OFFLINE (last seen: {})", 
                              source.getSourceIp(), source.getLastSeen());
                }
            }
            
            if (offlineCount > 0) {
                logger.info("Health check completed: {} collector(s) marked OFFLINE", offlineCount);
            }
            
        } catch (Exception e) {
            logger.error("Error during health check: {}", e.getMessage());
        }
    }
}
