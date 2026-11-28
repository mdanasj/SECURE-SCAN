package com.securescan.securescan.service;

import com.securescan.securescan.config.AppProperties;
import com.securescan.securescan.exception.ApiException;
import com.securescan.securescan.model.*;
import com.securescan.securescan.repository.RemediationRepository;
import com.securescan.securescan.repository.UploadedFileRepository;
import com.securescan.securescan.repository.VulnerabilityRepository;
import com.securescan.securescan.remediation.RemediationEngine;
import com.securescan.securescan.scanner.SastRuleEngine;
import com.securescan.securescan.util.LanguageDetector;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/** Rule-based remediation workflow: generate, review, approve and download patches. */
@Service
public class RemediationService {

    private final RemediationRepository remediationRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final UploadedFileRepository uploadRepository;
    private final FileStorageService fileStorage;
    private final RemediationEngine engine;
    private final SastRuleEngine sastEngine;
    private final AppProperties properties;

    public RemediationService(RemediationRepository remediationRepository,
                              VulnerabilityRepository vulnerabilityRepository,
                              UploadedFileRepository uploadRepository,
                              FileStorageService fileStorage,
                              RemediationEngine engine,
                              SastRuleEngine sastEngine,
                              AppProperties properties) {
        this.remediationRepository = remediationRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.uploadRepository = uploadRepository;
        this.fileStorage = fileStorage;
        this.engine = engine;
        this.sastEngine = sastEngine;
        this.properties = properties;
    }

    @Transactional
    public Remediation generate(String vulnerabilityRef, Long uploadId) {
        Vulnerability vulnerability = findVulnerability(vulnerabilityRef);
        SourceContext context = locateSource(vulnerability, uploadId);
        RemediationEngine.Result result = engine.generate(vulnerability, context.source());

        Remediation remediation = remediationRepository.findByVulnerabilityId(vulnerability.getId())
                .orElseGet(Remediation::new);
        remediation.setVulnerability(vulnerability);
        remediation.setOriginalCode(context.source());
        remediation.setCorrectedCode(result.correctedCode());
        remediation.setExplanation(result.explanation()
                + (context.located() ? "" : " Runtime evidence only; no matching source file was available."));
        remediation.setSecurityImprovement(result.improvement());
        remediation.setStatus(Enums.RemediationStatus.PENDING);
        remediation.setAutoPatched(result.autoPatched());
        remediation.setEngine("RULE_BASED_V1");
        remediation.setCreatedAt(java.time.LocalDateTime.now());
        remediation.setApprovedAt(null);
        remediation.setPatchFileName(safePatchName(vulnerability));
        return initialized(remediationRepository.save(remediation));
    }

    @Transactional(readOnly = true)
    public Remediation getForVulnerability(String vulnerabilityRef) {
        Vulnerability vulnerability = findVulnerability(vulnerabilityRef);
        Remediation remediation = remediationRepository.findByVulnerabilityId(vulnerability.getId())
                .orElseThrow(() -> ApiException.notFound(
                        "No remediation generated for " + vulnerabilityRef + ". Generate one first."));
        return initialized(remediation);
    }

    @Transactional
    public Remediation approve(Long remediationId) {
        Remediation remediation = remediationRepository.findById(remediationId)
                .orElseThrow(() -> ApiException.notFound("Remediation not found: " + remediationId));
        remediation.setStatus(Enums.RemediationStatus.APPROVED);
        remediation.setApprovedAt(java.time.LocalDateTime.now());
        Vulnerability vulnerability = remediation.getVulnerability();
        vulnerability.setStatus(Enums.VulnerabilityStatus.IN_PROGRESS);
        vulnerabilityRepository.save(vulnerability);
        return initialized(remediationRepository.save(remediation));
    }

    @Transactional
    public Remediation reject(Long remediationId) {
        Remediation remediation = remediationRepository.findById(remediationId)
                .orElseThrow(() -> ApiException.notFound("Remediation not found: " + remediationId));
        remediation.setStatus(Enums.RemediationStatus.REJECTED);
        return initialized(remediationRepository.save(remediation));
    }

    @Transactional(readOnly = true)
    public List<Remediation> list() {
        return remediationRepository.findAllByOrderByCreatedAtDesc().stream()
                .map(this::initialized)
                .toList();
    }

    /**
     * Forces lazy vulnerability fields to load while the service transaction is open.
     * Jackson serializes returned entities after the transaction closes, so leaving
     * these fields uninitialized would produce a LazyInitializationException.
     */
    private Remediation initialized(Remediation remediation) {
        remediation.getVulnerabilityId();
        remediation.getVulnerabilityName();
        remediation.getSeverity();
        remediation.getAffectedFile();
        return remediation;
    }

    /** Writes the corrected code to a controlled directory and returns the file to stream. */
    @Transactional(readOnly = true)
    public Path patchFile(Long remediationId) {
        Remediation remediation = remediationRepository.findById(remediationId)
                .orElseThrow(() -> ApiException.notFound("Remediation not found: " + remediationId));
        try {
            Path base = Paths.get(properties.getStorage().getReportDir()).toAbsolutePath().normalize();
            Files.createDirectories(base);
            Path target = base.resolve(safePatchName(remediation.getVulnerability())).normalize();
            if (!target.startsWith(base)) {
                throw ApiException.badRequest("Invalid patch path");
            }
            Files.writeString(target, remediation.getCorrectedCode() == null ? "" : remediation.getCorrectedCode(),
                    StandardCharsets.UTF_8);
            return target;
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not create patch file: " + ex.getMessage());
        }
    }

    private Vulnerability findVulnerability(String reference) {
        if (reference == null || reference.isBlank()) {
            throw ApiException.badRequest("Vulnerability reference is required");
        }
        return vulnerabilityRepository.findByVulnId(reference.trim())
                .or(() -> parseId(reference.trim()).flatMap(vulnerabilityRepository::findById))
                .orElseThrow(() -> ApiException.notFound("Vulnerability not found: " + reference));
    }

    private java.util.Optional<Long> parseId(String value) {
        try {
            return java.util.Optional.of(Long.parseLong(value));
        } catch (NumberFormatException ex) {
            return java.util.Optional.empty();
        }
    }

    private record SourceContext(String source, boolean located) {
    }

    private SourceContext locateSource(Vulnerability vulnerability, Long uploadId) {
        UploadedFile upload = null;
        if (uploadId != null) {
            upload = fileStorage.findUpload(uploadId);
        } else if (vulnerability.getSource() == Enums.DetectionSource.SAST && vulnerability.getScan() != null) {
            upload = uploadRepository.findByScanId(vulnerability.getScan().getId()).orElse(null);
        }

        if (upload != null) {
            for (FileStorageService.SourceFile sourceFile : fileStorage.sourceFiles(upload)) {
                boolean sameFile = vulnerability.getAffectedFile() != null
                        && (sourceFile.relativeName().equals(vulnerability.getAffectedFile())
                        || sourceFile.relativeName().endsWith("/" + vulnerability.getAffectedFile()));
                boolean ruleMatches = vulnerability.getRuleKey() != null
                        && sastEngine.analyze(sourceFile.relativeName(), sourceFile.language(),
                        read(sourceFile.path())).stream()
                        .anyMatch(f -> f.ruleKey().equals(vulnerability.getRuleKey()));
                if (sameFile || (uploadId != null && ruleMatches)) {
                    return new SourceContext(read(sourceFile.path()), true);
                }
            }
        }
        return new SourceContext(vulnerability.getCodeSnippet() == null ? "" : vulnerability.getCodeSnippet(), false);
    }

    private String read(Path path) {
        try {
            return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
        } catch (IOException ex) {
            return "";
        }
    }

    private String safePatchName(Vulnerability vulnerability) {
        String base = vulnerability.getAffectedFile() == null ? "source" : vulnerability.getAffectedFile();
        base = base.replace('\\', '/');
        base = base.substring(base.lastIndexOf('/') + 1);
        base = base.replaceAll("[^A-Za-z0-9._-]", "_");
        if (base.isBlank() || base.equals(".") || base.equals("..")) {
            base = "source";
        }
        String extension = LanguageDetector.extension(base);
        if (extension.isBlank()) {
            extension = switch (vulnerability.getLanguage() == null ? "" : vulnerability.getLanguage().toLowerCase(Locale.ROOT)) {
                case "python" -> "py";
                case "javascript" -> "js";
                case "php" -> "php";
                case "sql" -> "sql";
                case "html" -> "html";
                default -> "java";
            };
        }
        String nameWithoutExt = base.contains(".") ? base.substring(0, base.lastIndexOf('.')) : base;
        return "fixed-" + nameWithoutExt + "-" + vulnerability.getVulnId() + "." + extension;
    }
}
