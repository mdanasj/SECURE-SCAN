package com.securescan.securescan.service;

import com.securescan.securescan.boot.DemoBootstrap;
import com.securescan.securescan.repository.RemediationRepository;
import com.securescan.securescan.repository.ScanRepository;
import com.securescan.securescan.repository.UploadedFileRepository;
import com.securescan.securescan.repository.VulnerabilityRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Curated demonstration workflow with clearly labelled sample data. */
@Service
public class DemoService {

    private final DemoBootstrap bootstrap;
    private final SastService sastService;
    private final DastService dastService;
    private final UploadedFileRepository uploadRepository;
    private final ScanRepository scanRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final RemediationRepository remediationRepository;

    @Value("${server.port:8080}")
    private int serverPort;

    public DemoService(DemoBootstrap bootstrap, SastService sastService, DastService dastService,
                       UploadedFileRepository uploadRepository, ScanRepository scanRepository,
                       VulnerabilityRepository vulnerabilityRepository,
                       RemediationRepository remediationRepository) {
        this.bootstrap = bootstrap;
        this.sastService = sastService;
        this.dastService = dastService;
        this.uploadRepository = uploadRepository;
        this.scanRepository = scanRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.remediationRepository = remediationRepository;
    }

    public Map<String, Object> overview() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("demoUploadId", bootstrap.demoUploadId());
        result.put("projectName", "SecureScan Demo Project");
        result.put("projectFiles", DemoBootstrap.DEMO_FILES);
        result.put("sastTarget", "Bundled intentionally vulnerable source code (safe, no execution)");
        result.put("dastTargetUrl", demoTargetUrl());
        result.put("authorization", "The DAST target is a controlled local endpoint bundled with SecureScan.");
        result.put("disclaimer", "DEMO ENVIRONMENT: all findings from these workflows are labelled DEMO and "
                + "must not be mixed with results from real authorized scans.");
        return result;
    }

    public Object runSastDemo() {
        return sastService.scanUpload(bootstrap.demoUploadId(), "SecureScan Demo Project");
    }

    public Object runDastDemo() {
        return dastService.startDemoScan();
    }

    @Transactional
    public Map<String, Object> reset() {
        int scans = 0;
        int vulnerabilities = 0;
        for (var scan : scanRepository.findAll()) {
            if (!scan.isDemo()) {
                continue;
            }
            for (var vulnerability : vulnerabilityRepository.findByScanIdOrderByLineNumberAsc(scan.getId())) {
                remediationRepository.findByVulnerabilityId(vulnerability.getId())
                        .ifPresent(remediationRepository::delete);
                vulnerabilityRepository.delete(vulnerability);
                vulnerabilities++;
            }
            // The bundled sample upload is reused by future demo scans; detach it, do not delete it.
            uploadRepository.findByScanId(scan.getId()).ifPresent(upload -> {
                if (upload.isDemo()) {
                    upload.setScan(null);
                    uploadRepository.save(upload);
                } else {
                    uploadRepository.delete(upload);
                }
            });
            scanRepository.delete(scan);
            scans++;
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("deletedScans", scans);
        result.put("deletedVulnerabilities", vulnerabilities);
        result.put("message", "Demo scan results removed. The bundled sample project is still available.");
        return result;
    }

    private String demoTargetUrl() {
        return "http://localhost:" + serverPort + "/demo-target/vulnerable";
    }
}
