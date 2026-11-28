package com.securescan.securescan.controller;

import com.securescan.securescan.repository.ScanRepository;
import com.securescan.securescan.service.VulnerabilityService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/dashboard")
public class DashboardController {

    private final VulnerabilityService vulnerabilityService;
    private final ScanRepository scanRepository;

    public DashboardController(VulnerabilityService vulnerabilityService, ScanRepository scanRepository) {
        this.vulnerabilityService = vulnerabilityService;
        this.scanRepository = scanRepository;
    }

    @GetMapping("/stats")
    public Map<String, Object> stats() {
        Map<String, Object> result = new LinkedHashMap<>(vulnerabilityService.stats());
        result.put("recentScans", scanRepository.findAllByOrderByStartedAtDesc().stream().limit(6).toList());
        result.put("recentVulnerabilities", vulnerabilityService.search(null, null, null, null, null, null)
                .stream().limit(6).toList());
        return result;
    }
}
