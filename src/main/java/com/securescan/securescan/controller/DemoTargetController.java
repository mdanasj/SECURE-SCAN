package com.securescan.securescan.controller;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;

/**
 * Controlled, intentionally insecure local application used only for DAST demonstrations.
 * It serves static content and never executes user input.
 */
@RestController
@RequestMapping("/demo-target")
public class DemoTargetController {

    @Value("${server.port:8080}")
    private int serverPort;

    @GetMapping(value = "/vulnerable", produces = MediaType.TEXT_HTML_VALUE)
    public String vulnerablePage(HttpServletResponse response) {
        // Intentionally weak headers: this is the DAST training target.
        response.setHeader("X-Powered-By", "SecureScanDemo/1.0");
        response.setHeader("Server", "DemoServer 2.2");
        response.addHeader("Set-Cookie", "demoSession=abc123; Path=/");
        return """
                <!doctype html>
                <html lang="en">
                <head><title>SecureScan Demo Target</title></head>
                <body>
                  <h1>Controlled DAST Demonstration Target</h1>
                  <p>This page is deliberately missing security headers so SecureScan can demonstrate
                     non-destructive detection. It is not a real application.</p>
                  <p>Debug mode: enabled (APP_DEBUG=true)</p>
                  <p>Application version: 1.0.0-demo</p>
                </body>
                </html>
                """;
    }

    @GetMapping("/redirect-insecure")
    public ResponseEntity<Void> redirectToHttp() {
        return ResponseEntity.status(HttpStatus.FOUND)
                .header(HttpHeaders.LOCATION, "http://localhost:" + serverPort + "/demo-target/vulnerable")
                .build();
    }

    @GetMapping(value = "/health", produces = MediaType.APPLICATION_JSON_VALUE)
    public String health() {
        return "{\"status\":\"ok\",\"environment\":\"controlled-demo-target\"}";
    }
}
