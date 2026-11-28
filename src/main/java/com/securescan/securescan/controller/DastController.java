package com.securescan.securescan.controller;

import com.securescan.securescan.config.AppProperties;
import com.securescan.securescan.dto.Requests;
import com.securescan.securescan.model.Scan;
import com.securescan.securescan.service.DastService;
import com.securescan.securescan.service.ScanService;
import com.securescan.securescan.service.VulnerabilityService;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/dast")
public class DastController {

    private final DastService dastService;
    private final ScanService scanService;
    private final VulnerabilityService vulnerabilityService;
    private final AppProperties properties;

    public DastController(DastService dastService, ScanService scanService,
                          VulnerabilityService vulnerabilityService, AppProperties properties) {
        this.dastService = dastService;
        this.scanService = scanService;
        this.vulnerabilityService = vulnerabilityService;
        this.properties = properties;
    }

    @GetMapping("/policy")
    public Map<String, Object> policy() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("authorizationRequired", true);
        result.put("methods", java.util.List.of("HEAD", "GET"));
        result.put("maxRedirects", 3);
        result.put("connectTimeoutMs", properties.getDast().getConnectTimeoutMs());
        result.put("requestTimeoutMs", properties.getDast().getRequestTimeoutMs());
        result.put("maxResponseBytes", properties.getDast().getMaxResponseBytes());
        result.put("allowLocalDemo", properties.getDast().isAllowLocalDemo());
        result.put("allowPrivateTargets", properties.getDast().isAllowPrivateTargets());
        result.put("scope", "Only applications you own or are explicitly authorized to test may be scanned.");
        return result;
    }

    @PostMapping("/validate")
    public Map<String, Object> validate(@Valid @RequestBody Requests.TargetValidationRequest request) {
        return dastService.validateTarget(request);
    }

    @PostMapping("/scan")
    public Scan start(@Valid @RequestBody Requests.DastScanRequest request) {
        return dastService.start(request);
    }

    @GetMapping("/scans/{scanId}")
    public Scan status(@PathVariable Long scanId) {
        Scan scan = scanService.get(scanId);
        if (scan.getType() != com.securescan.securescan.model.Enums.ScanType.DAST) {
            throw com.securescan.securescan.exception.ApiException.badRequest("Scan is not a DAST scan");
        }
        return scan;
    }

    @GetMapping("/scans/{scanId}/vulnerabilities")
    public Object results(@PathVariable Long scanId) {
        scanService.get(scanId);
        return vulnerabilityService.search(null, null, null, null, scanId, null);
    }
}
