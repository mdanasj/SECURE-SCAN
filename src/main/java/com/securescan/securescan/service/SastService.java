package com.securescan.securescan.service;

import com.securescan.securescan.exception.ApiException;
import com.securescan.securescan.model.*;
import com.securescan.securescan.repository.ScanRepository;
import com.securescan.securescan.repository.VulnerabilityRepository;
import com.securescan.securescan.scanner.SastRuleEngine;
import com.securescan.securescan.util.LanguageDetector;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/** Orchestrates static analysis and persists findings as vulnerabilities. */
@Service
public class SastService {

    private final FileStorageService fileStorage;
    private final SastRuleEngine engine;
    private final ScanRepository scanRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final com.securescan.securescan.repository.UploadedFileRepository uploadRepository;

    public SastService(FileStorageService fileStorage, SastRuleEngine engine,
                       ScanRepository scanRepository, VulnerabilityRepository vulnerabilityRepository,
                       com.securescan.securescan.repository.UploadedFileRepository uploadRepository) {
        this.fileStorage = fileStorage;
        this.engine = engine;
        this.scanRepository = scanRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.uploadRepository = uploadRepository;
    }

    @Transactional
    public Scan scanUpload(Long uploadId, String projectName) {
        UploadedFile upload = fileStorage.findUpload(uploadId);
        List<FileStorageService.SourceFile> files = fileStorage.sourceFiles(upload);
        if (files.isEmpty()) {
            throw ApiException.badRequest("No supported source files were found in this upload. Supported: "
                    + String.join(", ", LanguageDetector.SUPPORTED));
        }
        String label = projectName != null && !projectName.isBlank()
                ? projectName.trim() : upload.getOriginalName();
        Scan scan = analyze(files, label, upload.isDemo());
        upload.setScan(scan);
        uploadRepository.save(upload);
        return scan;
    }

    @Transactional
    public Scan analyze(List<FileStorageService.SourceFile> files, String label, boolean demo) {
        LocalDateTime start = LocalDateTime.now();
        long startNanos = System.nanoTime();
        Scan scan = new Scan();
        scan.setType(Enums.ScanType.SAST);
        scan.setStatus(Enums.ScanStatus.RUNNING);
        scan.setTarget(label);
        scan.setLabel(label);
        scan.setDemo(demo);
        scan.setStartedAt(start);
        scan = scanRepository.saveAndFlush(scan);

        int total = 0;
        try {
            for (FileStorageService.SourceFile source : files) {
                String content = readSource(source.path());
                String language = source.language() == null ? "unknown" : source.language().toLowerCase(Locale.ROOT);
                for (SastRuleEngine.Finding finding : engine.analyze(source.relativeName(), language, content)) {
                    vulnerabilityRepository.save(toVulnerability(finding, scan, demo));
                    total++;
                }
            }
            scan.setStatus(Enums.ScanStatus.COMPLETED);
            scan.setSummary("Analyzed " + files.size() + " source file(s); " + total + " finding(s). "
                    + "Rule-based pattern analysis (not a full taint analysis).");
        } catch (RuntimeException ex) {
            scan.setStatus(Enums.ScanStatus.FAILED);
            scan.setErrorMessage(ex.getMessage());
            scan.setSummary("Static analysis failed");
            throw ex;
        } finally {
            scan.setCompletedAt(LocalDateTime.now());
            scan.setDurationMs((System.nanoTime() - startNanos) / 1_000_000);
            scan.setVulnerabilityCount(total);
            scanRepository.save(scan);
        }
        return scan;
    }

    private Vulnerability toVulnerability(SastRuleEngine.Finding finding, Scan scan, boolean demo) {
        Vulnerability v = new Vulnerability();
        v.setVulnId("SSV-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase(Locale.ROOT));
        v.setName(finding.name());
        v.setDescription(finding.description());
        v.setRisk(finding.risk());
        v.setSeverity(finding.severity());
        v.setSource(Enums.DetectionSource.SAST);
        v.setAffectedFile(finding.affectedFile());
        v.setLineNumber(finding.lineNumber());
        v.setDetectionDate(LocalDateTime.now());
        v.setRecommendation(finding.recommendation());
        v.setEvidence(finding.codeSnippet());
        v.setCodeSnippet(finding.codeSnippet());
        v.setRuleKey(finding.ruleKey());
        v.setCategory(finding.category());
        v.setLanguage(finding.language());
        v.setCwe(finding.cwe());
        v.setOwasp(finding.owasp());
        v.setStatus(Enums.VulnerabilityStatus.OPEN);
        v.setDemo(demo);
        v.setScan(scan);
        return v;
    }

    private String readSource(Path path) {
        try {
            return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Cannot read source file: " + ex.getMessage());
        }
    }
}
