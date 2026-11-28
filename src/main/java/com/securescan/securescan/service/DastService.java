package com.securescan.securescan.service;

import com.securescan.securescan.dto.Requests;
import com.securescan.securescan.exception.ApiException;
import com.securescan.securescan.model.Enums;
import com.securescan.securescan.model.Scan;
import com.securescan.securescan.repository.ScanRepository;
import com.securescan.securescan.util.TargetValidator;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

/** Public DAST API: authorization gate, target validation and scan creation. */
@Service
public class DastService {

    private final ScanRepository scanRepository;
    private final TargetValidator validator;
    private final DastScanWorker worker;

    public DastService(ScanRepository scanRepository, TargetValidator validator, DastScanWorker worker) {
        this.scanRepository = scanRepository;
        this.validator = validator;
        this.worker = worker;
    }

    public Map<String, Object> validateTarget(Requests.TargetValidationRequest request) {
        TargetValidator.Validation validation = validator.validate(request.target());
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("allowed", true);
        result.put("normalizedUrl", validation.normalizedUrl());
        result.put("demoTarget", validation.demoTarget());
        result.put("scopeNote", validation.note());
        result.put("checks", "HEAD/GET only; maximum 3 redirects; no exploitation or destructive payloads");
        return result;
    }

    @Transactional
    public Scan start(Requests.DastScanRequest request) {
        if (!request.authorized()) {
            throw ApiException.badRequest(
                    "You must confirm that you own this application or are explicitly authorized to test it.");
        }
        TargetValidator.Validation validation = validator.validate(request.target());
        Scan scan = new Scan();
        scan.setType(Enums.ScanType.DAST);
        scan.setStatus(Enums.ScanStatus.PENDING);
        scan.setTarget(validation.normalizedUrl());
        scan.setLabel(request.label() != null && !request.label().isBlank()
                ? request.label().trim() : validation.normalizedUrl());
        scan.setDemo(validation.demoTarget());
        scan.setStartedAt(LocalDateTime.now());
        scan.setVulnerabilityCount(0);
        scan = scanRepository.saveAndFlush(scan);
        worker.execute(scan.getId(), validation.normalizedUrl(), validation.demoTarget());
        return scan;
    }

    @Transactional
    public Scan startDemoScan() {
        String url = "http://localhost:" + port() + "/demo-target/vulnerable";
        Requests.DastScanRequest request = new Requests.DastScanRequest(url, "Controlled demo target", true);
        return start(request);
    }

    @org.springframework.beans.factory.annotation.Value("${server.port:8080}")
    private int serverPort;

    private int port() {
        return serverPort;
    }
}
