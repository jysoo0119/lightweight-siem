# Development Environment Setup

This document captures the practical setup steps for running the lightweight SIEM locally. Expand or adapt as needed for theoretical/method sections.

## 1) Prerequisites
- OS: Windows (PowerShell 5.1 shell assumed)
- Java: JDK 17+ (for Spring Boot / Maven wrapper)
- Node.js: v18+ with npm (for React frontend)
- PostgreSQL: v15+ running locally
- Git (version control)
- Optional: Docker (if you choose to containerize PostgreSQL or services)

## 2) Repository Layout (key parts)
- `siem-server/` — Spring Boot backend (Maven wrapper `mvnw.ps1`)
- `siem-frontend/` — React app (Create React App, `npm start`)
- `siem-agent/` — Agents/utilities (log generators/collectors via Maven)
- `reset-database.ps1` — Resets DB and seeds detection rules

## 3) Database Configuration (PostgreSQL)
- Connection (default, local):
  - URL: `jdbc:postgresql://localhost:5432/siem_db`
  - User: `admin`
  - Password: `siempass`
- Config file: `siem-server/src/main/resources/application.properties`
- Table schema is managed by the app (JPA/Hibernate `ddl-auto=none` assumes schema already created).

Example psql setup (adjust as needed):
```
psql -U postgres -c "CREATE DATABASE siem_db;"
psql -U postgres -c "CREATE USER admin WITH PASSWORD 'siempass';"
psql -U postgres -c "GRANT ALL PRIVILEGES ON DATABASE siem_db TO admin;"
```

## 4) Backend (Spring Boot)
- Install deps: none (uses Maven wrapper)
- Run (dev):
```
cd "siem-server"
./mvnw.ps1 spring-boot:run
```
- Port: `8080`
- Key configs: `application.properties` (server port, DB URL, logging), `pom.xml` (dependencies).

## 5) Frontend (React)
- Install deps (first time):
```
cd "siem-frontend"
npm install
```
- Run (dev):
```
npm start
```
- Port: `3000`
- Entry config: `package.json` (scripts/deps). CRA env overrides can use `.env` if needed.

## 6) Agent / Log Generators
- Location: `siem-agent/`
- Examples:
  - Simple web log generator (Apache-style access logs):
    ```
    cd "siem-agent"
    ./mvnw.ps1 exec:java "-Dexec.mainClass=com.siem.agent.webserver.SimpleWebServer"
    ```
  - File tailing / log sender (adjust target in `siem-agent/src/main/resources/application.properties`):
    ```
    server.url=http://localhost:8080
    target.log.file=test-logs.txt
    ```
- Runs on Java via Maven wrapper.

## 7) Rule Seeding / Maintenance
- Script: `reset-database.ps1`
- Purpose: clears logs/alerts/rules and seeds 20 production rules (including brute force, SQLi, XSS, etc.).
- Usage:
```
cd "lightweight-siem"
./reset-database.ps1
```

## 8) Common Ports
- Backend API: `8080`
- Frontend UI: `3000`
- SimpleWebServer test generator: `8000` (writes `access.log`)
- PostgreSQL (local default): `5432`

## 9) Version Control & Configuration Management
- Git repository at project root (commit code, not secrets).
- Use Maven wrapper (`mvnw.ps1`) and npm lockfiles to keep dependency versions consistent.
- Environment-specific settings live in:
  - Backend: `siem-server/src/main/resources/application.properties`
  - Agent: `siem-agent/src/main/resources/application.properties`
  - Frontend: optional `.env` (not committed) for CRA variables.

## 10) Quick Start Checklist
1) Ensure PostgreSQL is running with the configured DB/user.
2) Run `reset-database.ps1` to seed rules and clean state.
3) Start backend: `./mvnw.ps1 spring-boot:run` (in `siem-server`).
4) Start frontend: `npm start` (in `siem-frontend`).
5) (Optional) Start SimpleWebServer to generate web logs: `./mvnw.ps1 exec:java "-Dexec.mainClass=com.siem.agent.webserver.SimpleWebServer"`.
6) Open UI at `http://localhost:3000` and verify dashboard stats and alerts.

## 11) Notes for Theory/Documentation Expansion
- Document the 4-phase pipeline: Collection → Ingestion → Correlation → Response.
- Highlight detection strategies: STATELESS regex, SLIDING_WINDOW thresholds, GEO anomaly.
- Mention test data sources: sample logs, SimpleWebServer traffic, Windows event sample files.
- Capture screenshots of dashboard, alerts, upload analysis for evidence of working setup.
