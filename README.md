# SecureScan

SecureScan is a complete Spring Boot application for application security testing: real rule-based SAST, safe bounded DAST, explainable remediation, vulnerability management, scan history, and PDF/CSV reporting. It ships with a distinctive dark cybersecurity SaaS UI and a labelled demo environment.

## Quick start

Prerequisites: **Java 17**. Maven is not required — use the included wrapper.

```powershell
cd "C:\Users\Anas\OneDrive\Documents\Default Project"
.\mvnw.cmd spring-boot:run
```

Open <http://localhost:8080>. If port 8080 is already used by another service, set `$env:SERVER_PORT = "8081"` before the run command and open <http://localhost:8081> instead.

Sign in with:

- Username: `admin`
- Password: `SecureScan2026!`

The login screen prefills both values. They can be overridden with `securescan.auth.username` and `securescan.auth.password` in `src/main/resources/application.properties`.

Run the automated test suite:

```powershell
.\mvnw.cmd test
```

All 16 tests pass and cover detection rules, remediation rewrites, SSRF blocking, authentication, SAST/DAST/report/remediation APIs, PDF/CSV output, scan deletion, and demo reset/repeatability.

## What is implemented

| Area | What works |
|---|---|
| SAST | Secure upload of individual source files or ZIP archives; Java, Python, JavaScript, PHP, SQL, HTML and properties; ~25 detection rules; line numbers and code context; no uploaded code is executed. |
| Detection | SQLi, XSS, secrets/API keys, weak hashing/ciphers, insecure deserialization, missing input validation, path traversal, command injection, dynamic evaluation, debug/CORS/TLS misconfigurations, and more. |
| DAST | URL validation with SSRF guards, explicit authorization confirmation, bounded asynchronous HEAD/GET checks, redirect limits, response-size limits, timeouts, evidence, progress, and status polling. |
| Safety | Private/local targets blocked except the bundled `/demo-target/**` endpoint. No exploitation or destructive payloads. |
| Remediation | Deterministic rule-based source rewrites, original vs corrected side-by-side diff, explanations, risk improvement, approve/reject, and download of the corrected source. Unknown patterns receive explicit manual guidance rather than an invented patch. |
| Management | Unique `SSV-XXXXXXXX` IDs, severity/status/source filters, free-text search, status updates, dashboard statistics and security score. |
| Reports | Self-contained OpenPDF report with scan metadata, totals, severity distribution, findings, and prioritized recommendations; UTF-8 CSV export. |
| History | Every scan persisted in H2 with target, status, timing, finding count, and summary; filtering and deletion. |
| Demo | Bundled intentionally vulnerable source project plus a controlled local HTTP target; one-click SAST/DAST/reset; all demo findings labelled `DEMO`. |
| Frontend | Vanilla HTML/CSS/JS with local Chart.js, glass panels, responsive sidebar/topbar, KPI cards, doughnut/line/bar charts, tables, filters, diff viewer, and modal detail views. Every data action calls a real API. |

## Important file paths

All paths below are relative to `C:\Users\Anas\OneDrive\Documents\Default Project`.

### Build and configuration

- `pom.xml` — Spring Boot 3.2.1, Java 17, Spring Security, Spring Data JPA, H2, MySQL driver, OpenPDF, validation, Chart.js is served locally as a static asset.
- `src/main/resources/application.properties` — H2 file database, upload/report directories, upload limits, DAST timeouts/scope, demo credentials.
- `src/main/resources/application-mysql.properties` — MySQL profile using environment variables.
- `mvnw`, `mvnw.cmd`, `.mvn/wrapper/maven-wrapper.properties` — Maven wrapper.

### Backend

- `src/main/java/com/securescan/securescan/SecurescanApplication.java` — application bootstrap with async support.
- `config/SecurityConfig.java` — stateless Basic auth, public static/demo endpoints, JSON 401 response.
- `config/AppProperties.java` — typed configuration for auth, storage, upload and DAST settings.
- `model/Enums.java`, `Scan.java`, `Vulnerability.java`, `UploadedFile.java`, `Remediation.java` — JPA entities and enums.
- `repository/` — repositories for scans, findings, uploads and remediations.
- `scanner/SastRuleEngine.java`, `SastRule.java` — actual pattern-based detection rules with comment masking and bounded findings.
- `remediation/RemediationEngine.java` — deterministic source rewrites and guidance fallback.
- `service/FileStorageService.java` — extension/size/ZIP-entry/path-traversal protections.
- `service/SastService.java` — scan orchestration and persistence.
- `service/DastService.java`, `DastScanWorker.java` — safe asynchronous DAST workflow.
- `util/TargetValidator.java`, `LanguageDetector.java` — SSRF/scope enforcement and language detection.
- `service/VulnerabilityService.java` — search, filters, status updates, stats and charts data.
- `service/ScanService.java`, `ReportService.java`, `DemoService.java`, `RemediationService.java` — history, reports, demo workflow and remediation workflow.
- `boot/DemoBootstrap.java` — packages the bundled sample project into a normal upload on first startup.
- `controller/` — REST controllers for auth, dashboard, SAST, DAST, vulnerabilities, remediation, reports, scans, demo and the controlled DAST target.
- `exception/GlobalExceptionHandler.java`, `ApiException.java` — consistent JSON errors.

### Frontend

- `src/main/resources/static/index.html` — all application views.
- `src/main/resources/static/css/style.css` — visual system: dark navy/charcoal, cyan/violet accents, glass panels, gradients, grid background, responsive layout.
- `src/main/resources/static/js/app.js` — API client, charts, filters, scan flows, modals, diff viewer, downloads and progress polling.
- `src/main/resources/static/vendor/chart.umd.min.js` — bundled Chart.js; no external CDN dependency at runtime.

### Demo source project

- `src/main/resources/demo-project/src/main/java/com/example/demo/UserController.java`
- `src/main/resources/demo-project/src/main/java/com/example/demo/SessionManager.java`
- `src/main/resources/demo-project/src/main/resources/application.properties`
- `src/main/resources/demo-project/src/main/js/app.js`
- `src/main/resources/demo-project/src/main/py/legacy_auth.py`
- `src/main/resources/demo-project/src/main/php/legacy.php`
- `src/main/resources/demo-project/src/main/web/index.html`
- `src/main/resources/demo-project/schema.sql`

### Tests and documentation

- `src/test/java/com/securescan/securescan/SastRuleEngineTest.java`
- `src/test/java/com/securescan/securescan/RemediationEngineTest.java`
- `src/test/java/com/securescan/securescan/TargetValidatorTest.java`
- `src/test/java/com/securescan/securescan/SecureScanIntegrationTest.java`
- `docs/API.md` — endpoint reference.
- `docs/ARCHITECTURE.md` — component design and safety model.

## Storage

Default H2 file database: `./storage/db/securescan` (created on first run).

- Uploads: `./storage/uploads`
- Extracted source files: `./storage/extracted`
- Downloadable patches/reports: `./storage/reports`

H2 console: <http://localhost:8080/h2-console> (or the overridden port) — JDBC URL `jdbc:h2:file:./storage/db/securescan;AUTO_SERVER=TRUE`, user `sa`, blank password.

## Switching to MySQL 8

The application currently uses H2 by user decision. To use MySQL, set environment variables and activate the profile:

```powershell
$env:SECURESCAN_DB_URL = "jdbc:mysql://localhost:3306/securescan?createDatabaseIfNotExist=true&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC"
$env:SECURESCAN_DB_USER = "securescan"
$env:SECURESCAN_DB_PASSWORD = "your-password"
$env:SPRING_PROFILES_ACTIVE = "mysql"
.\mvnw.cmd spring-boot:run
```

`src/main/resources/application-mysql.properties` supplies the driver, dialect and `ddl-auto=update`. Create a database user with schema privileges first. Do not use `root` for the application.

## Guided demo

1. Open **Demo Lab** and read the warning.
2. Click **1 · Scan sample source with SAST**. The bundled project produces a large set of labelled findings.
3. Open **SAST Scanner** → **Findings** → **Inspect** a finding → **Generate fix** → review the side-by-side diff → **Approve** → **Download corrected source**.
4. Open **Vulnerabilities**, filter by `Demo only`, and change a status. Verify dashboard counts change.
5. Open **Demo Lab** → **2 · Scan local demo target with DAST**. Progress polls the real scan status endpoint; findings appear automatically.
6. Open **Reports**, select either scan, download PDF and CSV.
7. Open **Scan History** to inspect or delete scans.
8. Use **3 · Reset demo results** to clean demo-only data.

The DAST target is a controlled endpoint served by `DemoTargetController` at `/demo-target/vulnerable`. It deliberately omits security headers and exposes version banners; it never executes user input.

## Safety and limitations

- SAST is deterministic rule-based pattern matching, not full taint analysis. Findings require human review.
- Remediation applies safe, explainable rewrites only for known patterns; it never claims semantic correctness.
- DAST uses only HEAD/GET and header/body observations. It does not send SQLi/XSS payloads, attempt authentication bypass, mutate data, or scan private networks unless explicitly configured for a controlled lab.
- Authentication is in-memory demo security. Replace it with your identity provider before any non-demo deployment.
- File uploads are constrained by extension, size, ZIP entry count and path-traversal checks. Uploaded source is never compiled or executed.

## Verification checklist

```powershell
# Compile
.\mvnw.cmd -q -DskipTests compile

# Full automated suite
.\mvnw.cmd test

# Run application
.\mvnw.cmd spring-boot:run
```

Then verify in the browser: login → dashboard charts populated → demo SAST → finding detail → remediation generate/approve/download → vulnerability status update → demo DAST scan → reports PDF/CSV → history filters/delete → Demo Lab reset.
