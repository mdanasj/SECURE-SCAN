# SecureScan REST API

Base URL: `http://localhost:8080` (or the port set through `$env:SERVER_PORT`)

All `/api/**` endpoints except `/api/demo/**` require HTTP Basic authentication (`admin` / `SecureScan2026!` by default). `/demo-target/**` and static frontend assets are public. Errors are returned as JSON with `timestamp`, `status`, `error`, `message`, and `path`.

## Authentication and dashboard

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/auth/me` | Current username, authenticated flag and roles. |
| GET | `/api/dashboard/stats` | KPI totals, severity distribution, 7-day activity, recent scans and findings. |
| GET | `/api/vulnerabilities/stats` | Vulnerability-only statistics and security score. |

## SAST

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/sast/languages` | Supported languages/extensions and analysis disclaimer. |
| POST | `/api/sast/upload` (`multipart/form-data`, field `file`, optional `language`) | Store an upload without scanning. |
| POST | `/api/sast/scan` (`multipart/form-data`, fields `file`, optional `projectName`, `language`) | Upload and scan in one request; returns the `Scan`. |
| POST | `/api/sast/scan/uploaded` | Body `{"uploadId":1,"projectName":"...","language":"java"}`; scan a previous upload. |
| GET | `/api/sast/uploads` | Stored uploads. |
| GET | `/api/sast/scans/{scanId}/vulnerabilities` | Findings for a SAST scan. |
| GET | `/api/sast/vulnerabilities/{reference}` | Finding by `SSV-XXXXXXXX` or numeric ID. |

## DAST

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/dast/policy` | Authorization requirement, methods, timeouts, redirect limit, scope flags. |
| POST | `/api/dast/validate` | Body `{"target":"http://..."}`; validates syntax, scheme, credentials, private/local scope. |
| POST | `/api/dast/scan` | Body `{"target":"...","label":"...","authorized":true}`; queues a bounded async scan. |
| GET | `/api/dast/scans/{scanId}` | Scan status and progress (`progress` is derived from status). |
| GET | `/api/dast/scans/{scanId}/vulnerabilities` | Dynamic findings for the scan. |

Authorization must be `true`; the service rejects scans without explicit confirmation. Only `HEAD` and `GET` are sent, with connect/request timeouts, at most three redirects, and a response body cap. Private addresses are blocked unless the target is the bundled `/demo-target/**` path.

## Vulnerabilities

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/vulnerabilities` | Filters: `q`, `severity`, `source`, `status`, `scanId`, `demo`. |
| GET | `/api/vulnerabilities/{reference}` | Full finding with evidence and code context. |
| PATCH | `/api/vulnerabilities/{reference}/status` | Body `{"status":"OPEN|IN_PROGRESS|FIXED|ACCEPTED_RISK"}`. |

## Remediation

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/remediation/generate?uploadId={optional}` | Body `{"vulnerabilityId":"SSV-..."}`. Generates or replaces a deterministic fix. |
| GET | `/api/remediation` | All remediations with status and metadata. |
| GET | `/api/remediation/vulnerability/{reference}` | Existing fix for a finding; 404 if none. |
| GET | `/api/remediation/{id}/diff` | `originalCode`, `correctedCode`, `autoPatched`. |
| POST | `/api/remediation/{id}/approve` | Approve and move the finding to `IN_PROGRESS`. |
| POST | `/api/remediation/{id}/reject` | Reject a proposed fix. |
| GET | `/api/remediation/{id}/download` | Download corrected source as `text/plain` with a safe filename. |

## Reports and scan history

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/reports/{scanId}/summary` | Scan plus `pdfUrl` and `csvUrl`. |
| GET | `/api/reports/{scanId}/pdf` | OpenPDF assessment report (`application/pdf`). |
| GET | `/api/reports/{scanId}/csv` | UTF-8 CSV export. |
| GET | `/api/scans` | Filters: `type`, `status`, `demo`. Newest first. |
| GET | `/api/scans/{id}` | Scan detail. |
| DELETE | `/api/scans/{id}` | Delete the scan, its findings and related remediation; non-demo upload metadata is deleted and the shared demo upload is detached so it stays reusable. |

## Demo environment

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/demo/overview` | Public overview: demo upload ID, file list, SAST/DAST targets and disclaimer. |
| POST | `/api/demo/sast-scan` | Scan the bundled vulnerable source project. |
| POST | `/api/demo/dast-scan` | Scan the controlled local DAST endpoint. |
| POST | `/api/demo/reset` | Delete demo scans, findings and remediations; keep the sample project and its upload metadata so the demo can be repeated. |

## Controlled DAST target

| Method | Path | Purpose |
|---|---|---|
| GET | `/demo-target/vulnerable` | Intentionally insecure static HTML page with weak headers. |
| GET | `/demo-target/redirect-insecure` | Relative-to-configured-port redirect used to exercise redirect analysis. |
| GET | `/demo-target/health` | JSON health response. |

## curl examples

```powershell
$auth = "admin:SecureScan2026!"
$header = @{ Authorization = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($auth)) }

# Dashboard
Invoke-RestMethod http://localhost:8080/api/dashboard/stats -Headers $header

# Demo SAST scan
$scan = Invoke-RestMethod -Method Post http://localhost:8080/api/demo/sast-scan -Headers $header

# Findings
Invoke-RestMethod "http://localhost:8080/api/sast/scans/$($scan.id)/vulnerabilities" -Headers $header

# DAST validation
Invoke-RestMethod -Method Post http://localhost:8080/api/dast/validate -Headers $header `
  -ContentType application/json `
  -Body '{"target":"http://localhost:8080/demo-target/vulnerable"}'
```
