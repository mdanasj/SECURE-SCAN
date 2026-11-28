# SecureScan architecture

SecureScan is a single Spring Boot application with three layers: a vanilla browser UI, a REST/security layer, and a persistence/domain layer. It intentionally avoids external services so the whole platform can be demonstrated locally with Java 17 alone.

## Runtime topology

```text
Browser (index.html + style.css + app.js + local Chart.js)
        |
        | HTTP / JSON + HTTP Basic auth
        v
Spring Boot 3.2.1 (Tomcat, Spring MVC, Spring Security)
        |
        +-- REST controllers (/api/**)
        +-- Domain services (SAST, DAST, remediation, reports, demo)
        +-- Rule/remediation engines (pure Java, deterministic)
        +-- H2 file database (default) or MySQL 8 profile
        +-- Local storage directories (uploads, extracted source, patches, reports)
```

The frontend is served from `src/main/resources/static`, so there is no separate build step or CDN dependency. Chart.js is bundled locally at `static/vendor/chart.umd.min.js`.

## Request flow

1. **Login** — the UI sends `GET /api/auth/me` with a preemptive Basic header. The header is kept in `sessionStorage` and attached to every later API call.
2. **SAST** — `POST /api/sast/scan` receives multipart source/ZIP data. `FileStorageService` validates extension, size, ZIP entry count and path safety; `SastRuleEngine` scans decoded text; `SastService` persists a `Scan` plus `Vulnerability` rows with unique IDs.
3. **DAST** — `POST /api/dast/validate` checks scheme, credentials and target scope. `POST /api/dast/scan` requires `authorized=true`, persists a `PENDING` scan immediately, then `DastScanWorker` runs asynchronously with bounded `HEAD`/`GET` requests. The UI polls `GET /api/dast/scans/{id}` until terminal status.
4. **Remediation** — `POST /api/remediation/generate` asks `RemediationEngine` for a known deterministic rewrite or explicit manual guidance. Diff, approve, reject and download endpoints expose the review workflow.
5. **Reports/history** — `ReportService` renders OpenPDF and CSV output from stored scan/vulnerability data. `ScanService` maintains the audit trail and deletion.

## Safety model

### Static analysis

- Uploaded code is treated as **text only**; it is never compiled, interpreted or executed.
- Supported extensions are limited to source/config types; archives are bounded by byte size and entry count.
- ZIP entries are rejected on absolute paths, `..` traversal and unsafe destinations.
- Findings are capped per scan, and comments are masked before rule matching to reduce false positives.
- Rule patterns match suspicious sinks (for example `Runtime.exec`, `ObjectInputStream.readObject`, raw SQL concatenation), not imports or declarations alone.

### Dynamic analysis

- Authorization must be explicitly confirmed for every scan request.
- Only `HEAD` and `GET` are issued. No payloads, authentication bypass, form submission, mutation, or destructive verbs.
- Connect/request timeouts, a redirect cap, and a response body cap bound network and memory use.
- `TargetValidator` blocks private, loopback, link-local, metadata and non-HTTP(S) targets by default. The only loopback exception is the bundled `/demo-target/**` route.
- Private-target scanning is an explicit opt-in property for controlled labs (`securescan.dast.allow-private-targets=true`).

### Demo isolation

The bundled sample project and local DAST endpoint are deliberately insecure for teaching purposes. Their scans and findings carry `demo=true`, are filterable, and can be removed with `POST /api/demo/reset`. They are never mixed silently with real results.

## Domain model

| Entity | Purpose |
|---|---|
| `Scan` | One SAST or DAST execution: type, status, target, label, timing, duration, summary, finding count, demo flag. |
| `Vulnerability` | A finding with unique `SSV-XXXXXXXX` ID, severity, source, evidence, code context, CWE/OWASP metadata, lifecycle status and demo flag. |
| `Remediation` | Original/corrected code, explanation, security improvement, approval state, patch filename, engine version, auto-patch flag. |
| `UploadedFile` | Original filename, hashed storage name, language, size, path, extracted entry count and optional scan link. |

Relationships: one `Scan` has many `Vulnerability` rows; one `Vulnerability` has at most one `Remediation`; an `UploadedFile` may be linked to the scan that consumed it.

## Security

- Stateless HTTP Basic authentication with a BCrypt-encoded demo user from configuration.
- Public routes are limited to the frontend, H2 console, the controlled DAST target and the demo overview/actions.
- CSRF is disabled because the API is stateless and Basic-authenticated; production deployments should replace this with a real identity provider and CSRF strategy if cookie sessions are introduced.
- Errors are normalized to JSON by `GlobalExceptionHandler`; 401 responses use the same JSON shape.

## Persistence and configuration

`application.properties` defaults to a persistent H2 file database (`./storage/db/securescan`). `application-mysql.properties` is a ready profile using `SECURESCAN_DB_URL`, `SECURESCAN_DB_USER` and `SECURESCAN_DB_PASSWORD`. JPA uses `ddl-auto=update` for demo setup; use Flyway/Liquibase for production schema governance.

All operational limits live in `AppProperties` and are exposed to the UI where useful (for example `/api/dast/policy`).

## Extension points

- **New SAST rules** — add a `SastRule` in `SastRuleEngine.defineRules()`. Rules carry key, title, severity, category, language set, regex, description, risk, recommendation, CWE and OWASP metadata.
- **New remediation patterns** — add a branch to `RemediationEngine`; keep rewrites narrow and explainable, and return guidance when a safe rewrite cannot be proven.
- **Real AI provider** — keep the `RemediationEngine` contract and add an implementation behind the same service; the UI already renders original/corrected code, explanation, status and engine name.
- **Real target scanning** — supply an authorized target and enable private-target policy only in an isolated lab. The `HEAD`/`GET` worker remains the safety boundary.
