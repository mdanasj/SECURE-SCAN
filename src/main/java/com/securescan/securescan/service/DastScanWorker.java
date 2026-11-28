package com.securescan.securescan.service;

import com.securescan.securescan.config.AppProperties;
import com.securescan.securescan.model.Enums;
import com.securescan.securescan.model.Scan;
import com.securescan.securescan.model.Vulnerability;
import com.securescan.securescan.repository.ScanRepository;
import com.securescan.securescan.repository.VulnerabilityRepository;
import com.securescan.securescan.util.TargetValidator;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;

/** Executes bounded, read-only DAST checks in a background thread. */
@Component
public class DastScanWorker {

    private record ResponseData(URI finalUrl, int status, Map<String, List<String>> headers,
                                String body, boolean downgradedRedirect, List<String> trace) {
    }

    private record Finding(String ruleKey, String name, Enums.Severity severity, String category,
                           String description, String risk, String recommendation, String evidence,
                           String cwe, String owasp) {
    }

    private static final int MAX_HOPS = 3;

    private final ScanRepository scanRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final TargetValidator validator;
    private final AppProperties properties;

    public DastScanWorker(ScanRepository scanRepository, VulnerabilityRepository vulnerabilityRepository,
                          TargetValidator validator, AppProperties properties) {
        this.scanRepository = scanRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.validator = validator;
        this.properties = properties;
    }

    @Async("scanExecutor")
    @Transactional
    public void execute(Long scanId, String targetUrl, boolean demo) {
        Scan scan = scanRepository.findById(scanId).orElse(null);
        if (scan == null) {
            return;
        }
        scan.setStatus(Enums.ScanStatus.RUNNING);
        scanRepository.save(scan);
        long start = System.nanoTime();
        int count = 0;
        try {
            ResponseData response = fetch(URI.create(targetUrl));
            List<Finding> findings = inspect(response);
            for (Finding finding : findings) {
                vulnerabilityRepository.save(toVulnerability(finding, response, scan, demo));
                count++;
            }
            scan.setStatus(Enums.ScanStatus.COMPLETED);
            scan.setSummary("Non-destructive DAST checks against " + response.finalUrl()
                    + " (HTTP " + response.status() + "). " + findings.size() + " finding(s).");
        } catch (Exception ex) {
            scan.setStatus(Enums.ScanStatus.FAILED);
            scan.setErrorMessage(ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage());
            scan.setSummary("Dynamic scan could not be completed");
        } finally {
            scan.setCompletedAt(LocalDateTime.now());
            scan.setDurationMs((System.nanoTime() - start) / 1_000_000);
            scan.setVulnerabilityCount(count);
            scanRepository.save(scan);
        }
    }

    private ResponseData fetch(URI initial) throws Exception {
        AppProperties.Dast config = properties.getDast();
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(config.getConnectTimeoutMs()))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        URI current = initial;
        List<String> trace = new ArrayList<>();
        boolean downgraded = false;

        for (int hop = 0; hop <= MAX_HOPS; hop++) {
            HttpRequest request = HttpRequest.newBuilder(current)
                    .timeout(Duration.ofMillis(config.getRequestTimeoutMs()))
                    .header("User-Agent", "SecureScan/1.0 (authorized security assessment)")
                    .method("HEAD", HttpRequest.BodyPublishers.noBody())
                    .build();
            HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            trace.add("HEAD " + current + " -> " + response.statusCode());
            closeBody(response);

            int status = response.statusCode();
            if (status >= 300 && status < 400) {
                String location = firstHeader(response, "location");
                if (location == null) {
                    return readBody(client, current, trace, downgraded, status, response.headers());
                }
                TargetValidator.Validation redirect = validator.validateRedirect(current, location);
                if ("https".equalsIgnoreCase(current.getScheme())
                        && "http".equalsIgnoreCase(redirect.uri().getScheme())) {
                    downgraded = true;
                }
                current = redirect.uri();
                if (hop == MAX_HOPS) {
                    trace.add("Redirect limit reached; stopped following redirects");
                    return new ResponseData(current, status, Map.of(), "", downgraded, trace);
                }
                continue;
            }
            return readBody(client, current, trace, downgraded, status, response.headers());
        }
        return new ResponseData(current, 0, Map.of(), "", downgraded, trace);
    }

    private ResponseData readBody(HttpClient client, URI uri, List<String> trace, boolean downgraded,
                                  int headStatus, HttpHeaders headers) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofMillis(properties.getDast().getRequestTimeoutMs()))
                .header("User-Agent", "SecureScan/1.0 (authorized security assessment)")
                .GET()
                .build();
        HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
        trace.add("GET " + uri + " -> " + response.statusCode());
        String body;
        try (InputStream in = response.body()) {
            if (in == null) {
                body = "";
            } else {
                byte[] bytes = in.readNBytes(properties.getDast().getMaxResponseBytes());
                body = new String(bytes, StandardCharsets.UTF_8);
            }
        }
        Map<String, List<String>> joined = new HashMap<>(headers.map());
        response.headers().map().forEach((key, value) ->
                joined.merge(key, value, (a, b) -> {
                    List<String> merged = new ArrayList<>(a);
                    merged.addAll(b);
                    return merged;
                }));
        return new ResponseData(uri, response.statusCode() == 0 ? headStatus : response.statusCode(),
                joined, body, downgraded, trace);
    }

    private void closeBody(HttpResponse<InputStream> response) {
        try {
            if (response.body() != null) {
                response.body().close();
            }
        } catch (Exception ignored) {
            // Nothing else to do for a discarded HEAD body.
        }
    }

    private static String firstHeader(HttpResponse<InputStream> response, String name) {
        return response.headers().firstValue(name).orElse(null);
    }

    private List<Finding> inspect(ResponseData response) {
        List<Finding> findings = new ArrayList<>();
        String url = response.finalUrl().toString();
        Map<String, List<String>> headers = caseInsensitive(response.headers());

        if ("http".equalsIgnoreCase(response.finalUrl().getScheme())) {
            findings.add(finding("DAST_HTTP_NOT_TLS", "Application served over plaintext HTTP",
                    Enums.Severity.HIGH, "Transport security",
                    "The target responds over HTTP without TLS.",
                    "Credentials and session cookies can be intercepted in transit.",
                    "Enable HTTPS everywhere and redirect HTTP traffic to HTTPS.",
                    "Final URL: " + url, "CWE-319", "A02:2021 Cryptographic Failures"));
        }
        if (response.downgradedRedirect()) {
            findings.add(finding("DAST_HTTPS_DOWNGRADE", "Insecure HTTPS to HTTP redirect",
                    Enums.Severity.HIGH, "Transport security",
                    "A redirect from HTTPS sends the client to an HTTP URL.",
                    "A man-in-the-middle can downgrade the connection and capture data.",
                    "Keep redirects on HTTPS and use HSTS to prevent downgrade.",
                    "Redirect chain: " + String.join(" | ", response.trace()),
                    "CWE-319", "A02:2021 Cryptographic Failures"));
        }

        checkMissing(headers, "strict-transport-security", "DAST_MISSING_HSTS",
                "Missing HTTP Strict-Transport-Security", Enums.Severity.MEDIUM, "Security headers",
                "The response does not advertise HSTS.",
                "Browsers may use plaintext HTTP on later visits.",
                "Send Strict-Transport-Security: max-age=31536000; includeSubDomains (after verifying HTTPS).",
                "CWE-319", "A02:2021 Cryptographic Failures", findings);

        checkMissing(headers, "x-content-type-options", "DAST_MISSING_CONTENT_TYPE_OPTIONS",
                "Missing X-Content-Type-Options", Enums.Severity.LOW, "Security headers",
                "The response lacks X-Content-Type-Options: nosniff.",
                "Browsers may sniff a response as a different content type and execute it.",
                "Send X-Content-Type-Options: nosniff on all responses.",
                "CWE-16", "A05:2021 Security Misconfiguration", findings);

        String frameOptions = combined(headers, "x-frame-options");
        String csp = combined(headers, "content-security-policy");
        boolean frameAncestors = csp != null && csp.toLowerCase(Locale.ROOT).contains("frame-ancestors");
        if ((frameOptions == null || frameOptions.isBlank()) && !frameAncestors) {
            findings.add(finding("DAST_CLICKJACKING", "Missing clickjacking protection",
                    Enums.Severity.MEDIUM, "Security headers",
                    "No X-Frame-Options header or CSP frame-ancestors directive was found.",
                    "The page can be framed by an attacker site and used for UI redressing.",
                    "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
                    "Target: " + url, "CWE-1021", "A05:2021 Security Misconfiguration"));
        }

        checkMissing(headers, "referrer-policy", "DAST_MISSING_REFERRER_POLICY",
                "Missing Referrer-Policy", Enums.Severity.LOW, "Security headers",
                "The response does not define a Referrer-Policy.",
                "Sensitive URLs may leak to third parties through the Referer header.",
                "Send Referrer-Policy: strict-origin-when-cross-origin.",
                "CWE-200", "A05:2021 Security Misconfiguration", findings);

        if (csp == null || csp.isBlank()) {
            findings.add(finding("DAST_MISSING_CSP", "Missing Content Security Policy",
                    Enums.Severity.MEDIUM, "Security headers",
                    "No Content-Security-Policy header was found.",
                    "XSS and data injection attacks are harder to contain without a CSP.",
                    "Introduce a restrictive CSP starting with default-src 'self' and remove unsafe directives.",
                    "Target: " + url, "CWE-1021", "A05:2021 Security Misconfiguration"));
        } else if (csp.toLowerCase(Locale.ROOT).contains("unsafe-inline")
                || csp.contains("*")) {
            findings.add(finding("DAST_WEAK_CSP", "Weak Content Security Policy",
                    Enums.Severity.MEDIUM, "Security headers",
                    "The CSP allows unsafe-inline scripts or a wildcard source.",
                    "The policy is too permissive to reliably block injected scripts.",
                    "Remove 'unsafe-inline' and wildcards; use nonces or hashes for legitimate inline code.",
                    "Content-Security-Policy: " + abbreviate(csp, 300), "CWE-1021",
                    "A05:2021 Security Misconfiguration"));
        }

        List<String> cookies = headers.getOrDefault("set-cookie", List.of());
        for (String cookie : cookies) {
            String lower = cookie.toLowerCase(Locale.ROOT);
            List<String> missing = new ArrayList<>();
            if (!lower.contains("secure")) {
                missing.add("Secure");
            }
            if (!lower.contains("httponly")) {
                missing.add("HttpOnly");
            }
            if (!lower.contains("samesite")) {
                missing.add("SameSite");
            }
            if (!missing.isEmpty()) {
                findings.add(finding("DAST_INSECURE_COOKIE", "Insecure cookie attributes",
                        Enums.Severity.MEDIUM, "Session management",
                        "A cookie is missing attributes: " + String.join(", ", missing) + ".",
                        "The cookie may be sent over HTTP, read by scripts, or used in CSRF attacks.",
                        "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies.",
                        "Set-Cookie: " + abbreviate(cookie, 300), "CWE-614",
                        "A05:2021 Security Misconfiguration"));
                break;
            }
        }

        String poweredBy = combined(headers, "x-powered-by");
        String server = combined(headers, "server");
        if (poweredBy != null || (server != null && server.matches("(?i).*[0-9].*"))) {
            findings.add(finding("DAST_TECH_DISCLOSURE", "Technology information disclosure",
                    Enums.Severity.LOW, "Information disclosure",
                    "Response headers disclose framework or server version details.",
                    "Attackers can map known vulnerabilities to the disclosed version.",
                    "Remove or genericize Server and X-Powered-By headers.",
                    "Server: " + nullToEmpty(server) + " | X-Powered-By: " + nullToEmpty(poweredBy),
                    "CWE-200", "A05:2021 Security Misconfiguration"));
        }

        String lowerBody = response.body() == null ? "" : response.body().toLowerCase(Locale.ROOT);
        if (lowerBody.contains("index of /")) {
            findings.add(finding("DAST_DIRECTORY_LISTING", "Directory listing enabled",
                    Enums.Severity.MEDIUM, "Information disclosure",
                    "The response looks like a directory index page.",
                    "File names and paths may be exposed to unauthenticated users.",
                    "Disable directory indexes on the web server.",
                    "Body begins: " + abbreviate(response.body(), 300), "CWE-548",
                    "A05:2021 Security Misconfiguration"));
        }
        boolean stackTrace = lowerBody.contains("exception") && (lowerBody.contains("\tat ")
                || lowerBody.contains("traceback") || lowerBody.contains("stacktrace"));
        boolean sqlError = lowerBody.contains("sqlsyntaxerrorexception") || lowerBody.contains("warning: mysql");
        boolean debugPage = lowerBody.contains("debug mode") || lowerBody.contains("app_debug");
        if (stackTrace || sqlError || debugPage) {
            findings.add(finding("DAST_VERBOSE_ERROR", "Verbose error or debug information exposed",
                    Enums.Severity.MEDIUM, "Information disclosure",
                    "The response body contains a stack trace, database error, or debug banner.",
                    "Internal paths, queries and library versions may be revealed.",
                    "Disable debug output in production and return generic error pages.",
                    "Body excerpt: " + abbreviate(response.body(), 300), "CWE-209",
                    "A05:2021 Security Misconfiguration"));
        }

        if (response.status() >= 500) {
            findings.add(finding("DAST_SERVER_ERROR", "Server error response observed",
                    Enums.Severity.LOW, "Availability",
                    "The target returned HTTP " + response.status() + ".",
                    "Error responses may expose internal state or indicate misconfiguration.",
                    "Investigate the application logs and return controlled error responses.",
                    "HTTP status: " + response.status() + " for " + url, "CWE-388",
                    "A05:2021 Security Misconfiguration"));
        }
        return findings;
    }

    private void checkMissing(Map<String, List<String>> headers, String header, String ruleKey,
                              String name, Enums.Severity severity, String category, String description,
                              String risk, String recommendation, String cwe, String owasp,
                              List<Finding> findings) {
        String value = combined(headers, header);
        if (value == null || value.isBlank()) {
            findings.add(finding(ruleKey, name, severity, category, description, risk, recommendation,
                    "Missing response header: " + header, cwe, owasp));
        }
    }

    private Finding finding(String ruleKey, String name, Enums.Severity severity, String category,
                            String description, String risk, String recommendation, String evidence,
                            String cwe, String owasp) {
        return new Finding(ruleKey, name, severity, category, description, risk, recommendation,
                evidence, cwe, owasp);
    }

    private Vulnerability toVulnerability(Finding f, ResponseData response, Scan scan, boolean demo) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setVulnId("SSV-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase(Locale.ROOT));
        vulnerability.setName(f.name());
        vulnerability.setDescription(f.description());
        vulnerability.setRisk(f.risk());
        vulnerability.setSeverity(f.severity());
        vulnerability.setSource(Enums.DetectionSource.DAST);
        vulnerability.setTargetUrl(response.finalUrl().toString());
        vulnerability.setDetectionDate(LocalDateTime.now());
        vulnerability.setRecommendation(f.recommendation());
        vulnerability.setEvidence(f.evidence() + "\n" + String.join("\n", response.trace()));
        vulnerability.setRuleKey(f.ruleKey());
        vulnerability.setCategory(f.category());
        vulnerability.setCwe(f.cwe());
        vulnerability.setOwasp(f.owasp());
        vulnerability.setStatus(Enums.VulnerabilityStatus.OPEN);
        vulnerability.setDemo(demo);
        vulnerability.setScan(scan);
        return vulnerability;
    }

    private static Map<String, List<String>> caseInsensitive(Map<String, List<String>> headers) {
        Map<String, List<String>> result = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        headers.forEach((key, value) -> result.put(key.toLowerCase(Locale.ROOT), value));
        return result;
    }

    private static String combined(Map<String, List<String>> headers, String name) {
        List<String> values = headers.get(name.toLowerCase(Locale.ROOT));
        return values == null || values.isEmpty() ? null : String.join("; ", values);
    }

    private static String combined(Map<String, List<String>> headers, String name, String defaultValue) {
        String value = combined(headers, name);
        return value == null ? defaultValue : value;
    }

    private static String abbreviate(String value, int max) {
        if (value == null) {
            return "";
        }
        String normalized = value.replaceAll("\\s+", " ").trim();
        return normalized.length() > max ? normalized.substring(0, max) + " ..." : normalized;
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
