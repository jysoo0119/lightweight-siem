# 5.2 Coding and Implementation

This section documents the coding process, standards, conventions, and best practices applied across the lightweight SIEM. Use this as the basis for theoretical explanation and methodology.

## Coding Process
- **Layered architecture**: Controllers → Services → Repositories → Entities/DTOs.
- **Small, focused changes**: Surgical edits to match requested behavior (e.g., in‑memory upload analysis).
- **Incremental validation**: Run locally; verify API/UI; adjust rules via `reset-database.ps1`.
- **Config‑driven**: Environment settings in `application.properties` (backend/agent) and `package.json` scripts (frontend).
- **Error handling first**: Fail early with clear error responses (e.g., unsupported log formats).
- **Traceability**: Reference exact file paths in PR/changes to map behavior to code.

## Coding Standards & Best Practices (Backend ‑ Spring Boot)
- **Controllers**: REST endpoints using `@RestController`, return `ResponseEntity` with explicit status.
  - Example: `siem-server/src/main/java/com/siem/server/controller/IngestionController.java`
- **Services**: Encapsulate detection logic; single‑responsibility services:
  - `DetectionService` (routes by rule type), `SlidingWindowService`, `GeoAnomalyService`, `CorrelationEngine`.
- **Repositories (JPA)**: Use `JpaRepository` for persistence and custom queries when needed.
- **Entities**: Annotated with JPA (`@Entity`, `@Table`, `@Id`), JSON fields via `@JdbcTypeCode(SqlTypes.JSON)`.
  - `LogEntry`, `Alert`, `CorrelationRule`, `LogSource`, `UserIpHistory`.
- **Input sanitization**: Remove control/null bytes to prevent parsing/encoding issues.
  - See `cleanString()` in `IngestionController.java`.
- **Configuration management**: Externalize configuration in `application.properties`.
  - DB URL/credentials, server port, logging levels.
- **Logging**: Use SLF4J (`logger.info/warn/error`) with structured messages.
- **Error responses**: Consistent `400` for bad uploads (unsupported types), `500` for server errors.
- **Security posture (app level)**:
  - Reject unsupported uploads (`UNSUPPORTED`), avoid DB pollution (upload analysis in-memory).
  - Cap risk scores (`Math.min(100, score)`), avoid exception leakage in responses.

## Coding Standards & Best Practices (Frontend ‑ React)
- **Functional components + hooks**: Simpler state/control flows.
- **Naming**: PascalCase components, camelCase props/state; descriptive file names.
- **UI/UX**: Severity badges, minimal controls; simplified Alerts details view.
  - `siem-frontend/src/components/AlertsPage.js` and `AlertsPage.css`.
- **Data fetch**: Use fetch/axios with clear loading/error states where applicable.
- **Separation of concerns**: Components focused on display; backend performs analysis.

## Coding Standards & Best Practices (Agent / Utilities)
- **Java agents**: Runnable utilities via Maven exec:
  - `SimpleWebServer` (Apache access log generator), `LogAgent` (file sender), `WindowsEventCollector` (Windows events).
- **Config files**: `siem-agent/src/main/resources/application.properties` (server URL, target log file).
- **Graceful I/O**: Append logs safely; print concise console lines; handle exceptions.

## Conventions & Guidelines
- **Package naming**: `com.siem.server.*` and `com.siem.agent.*`.
- **Endpoint naming**: `/api/v1/...` consistently across controllers.
- **Rule modeling**: `STATELESS`, `SLIDING_WINDOW`, `GEO` via `CorrelationRule.ruleType`.
- **Detection flow**: Ingestion → save log → `correlationEngine.analyze()` → route by rule → create alert.
- **File type detection**: Apache/Syslog/Windows/IIS via regex sample counts; return `UNSUPPORTED` if none match.
  - `LogUploadController.detectLogType()`.
- **Upload analysis**: In‑memory parsing only; compute severity breakdown + risk score.
  - `LogUploadController.analyzeThreatLevel()` and `calculateRiskScore()`.
- **Maintenance**: `reset-database.ps1` deletes logs/alerts/rules and seeds production rules.

## Key Code Locations (for explanation/snippets)
- **Ingestion API**: `siem-server/src/main/java/com/siem/server/controller/IngestionController.java` (sanitization, save, analyze).
- **Detection orchestration**: `siem-server/src/main/java/com/siem/server/service/CorrelationEngine.java`.
- **Rule evaluation**: `siem-server/src/main/java/com/siem/server/service/DetectionService.java`.
- **Sliding window**: `siem-server/src/main/java/com/siem/server/service/SlidingWindowService.java`.
- **Geo anomaly**: `siem-server/src/main/java/com/siem/server/service/GeoAnomalyService.java`.
- **Risk scoring**: `siem-server/src/main/java/com/siem/server/controller/LogUploadController.java` (`calculateRiskScore`).
- **Type detection & analysis**: `siem-server/src/main/java/com/siem/server/controller/LogUploadController.java`.
- **Entities/Repositories**: `siem-server/src/main/java/com/siem/server/model/*`, `siem-server/src/main/java/com/siem/server/repository/*`.
- **Frontend Alerts page**: `siem-frontend/src/components/AlertsPage.js`, styles in `AlertsPage.css`.
- **Agent utilities**: `siem-agent/src/main/java/com/siem/agent/...`.

## Example Practices to Highlight in Theory
- **Defensive parsing**: sample lines; fallback to `UNSUPPORTED` when none match.
- **In‑memory upload analysis**: prevents DB pollution during demos/tests.
- **Thresholded detection**: sliding window alerts only when counts exceed rule thresholds.
- **Behavioral detection**: GEO anomaly on new IP per user.
- **Observability**: dashboard stats derived from DB queries (logs today, active rules, alert counts).

## Inline Code Snippets (for the report)

1) Input hardening (`cleanString`) — `siem-server/src/main/java/com/siem/server/controller/IngestionController.java`

```java
private String cleanString(String input) {
  if (input == null) {
    return null;
  }
  return input.replaceAll("\u0000", "").replaceAll("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f]", "");
}
```

2) File type detection (`detectLogType`) — `siem-server/src/main/java/com/siem/server/controller/LogUploadController.java`

```java
private String detectLogType(List<String> lines) {
  int apacheCount = 0;
  int syslogCount = 0;
  int windowsCount = 0;
  int iisCount = 0;

  int sampleSize = Math.min(50, lines.size());
  for (int i = 0; i < sampleSize; i++) {
    String line = lines.get(i);
    if (APACHE_PATTERN.matcher(line).find()) { apacheCount++; }
    if (SYSLOG_PATTERN.matcher(line).find()) { syslogCount++; }
    if (WINDOWS_EVENT_PATTERN.matcher(line).find()) { windowsCount++; }
    if (IIS_PATTERN.matcher(line).find()) { iisCount++; }
  }

  int maxCount = Math.max(Math.max(apacheCount, syslogCount), Math.max(windowsCount, iisCount));
  if (maxCount == 0) {
    return "UNSUPPORTED";
  } else if (maxCount == apacheCount) {
    return "WEB_ACCESS";
  } else if (maxCount == syslogCount) {
    return "syslog";
  } else if (maxCount == windowsCount) {
    return "WINDOWS_EVENT";
  } else {
    return "IIS";
  }
}
```

3) Reject unsupported uploads (early return) — `siem-server/src/main/java/com/siem/server/controller/LogUploadController.java`

```java
// Detect log type
String detectedType = detectLogType(lines);
response.put("detectedLogType", detectedType);
response.put("totalLines", lines.size());
response.put("fileName", file.getOriginalFilename());

// Check if file is supported
if ("UNSUPPORTED".equals(detectedType)) {
  response.put("error", "File format not supported. Only WEB_ACCESS, syslog, WINDOWS_EVENT, and IIS log formats are accepted.");
  response.put("status", "unsupported");
  return ResponseEntity.badRequest().body(response);
}
```

4) Stateless rule check → alert — `siem-server/src/main/java/com/siem/server/service/DetectionService.java`

```java
private void checkStatelessRule(LogEntry log, CorrelationRule rule) {
  try {
    Pattern pattern = Pattern.compile(rule.getPatternRegex());
    String content = log.getRawMessage();
    if (content != null && pattern.matcher(content).find()) {
      logger.warn("THREAT DETECTED: Rule '{}' matched log {}", rule.getName(), log.getId());
      Alert alert = new Alert(
        rule.getId(),
        log.getId(),
        String.format("Rule '%s' triggered: %s", rule.getName(), rule.getDescription()),
        rule.getSeverity()
      );
      alertRepository.save(alert);
      logger.info("Alert created: {} severity={}", alert.getId(), alert.getSeverity());
    }
  } catch (Exception e) {
    logger.error("Error checking rule {}: {}", rule.getId(), e.getMessage());
  }
}
```

5) Sliding window correlation (thresholded alerts) — `siem-server/src/main/java/com/siem/server/service/SlidingWindowService.java`

```java
public void checkSlidingWindow(LogEntry log, CorrelationRule rule) {
  if (rule.getThreshold() == null || rule.getTimeWindowMinutes() == null) {
    logger.warn("Rule {} missing threshold or time window", rule.getName());
    return;
  }
  try {
    Pattern pattern = Pattern.compile(rule.getPatternRegex());
    if (!pattern.matcher(log.getRawMessage()).find()) { return; }

    Instant windowStart = Instant.now().minus(rule.getTimeWindowMinutes(), ChronoUnit.MINUTES);
    long count = logEntryRepository.deepSearch(
        log.getLogType(), log.getSourceIp(), windowStart.toString(), null, null)
      .stream()
      .filter(entry -> pattern.matcher(entry.getRawMessage()).find())
      .count();

    if (count >= rule.getThreshold()) {
      Alert alert = new Alert(
        rule.getId(),
        log.getId(),
        String.format("Sliding window alert: %d events from %s in %d minutes (threshold: %d). %s",
            count, log.getSourceIp(), rule.getTimeWindowMinutes(), rule.getThreshold(), rule.getDescription()),
        rule.getSeverity()
      );
      alertRepository.save(alert);
    }
  } catch (Exception e) {
    logger.error("Error checking sliding window rule {}: {}", rule.getId(), e.getMessage());
  }
}
```

6) Risk score computation — `siem-server/src/main/java/com/siem/server/controller/LogUploadController.java`

```java
private int calculateRiskScore(int critical, int high, int medium, int low) {
  int score = (critical * 25) + (high * 10) + (medium * 5) + (low * 2);
  return Math.min(100, score);
}
```

