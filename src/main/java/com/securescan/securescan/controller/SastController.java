package com.securescan.securescan.controller;

import com.securescan.securescan.dto.Requests;
import com.securescan.securescan.model.Scan;
import com.securescan.securescan.model.UploadedFile;
import com.securescan.securescan.model.Vulnerability;
import com.securescan.securescan.repository.UploadedFileRepository;
import com.securescan.securescan.service.FileStorageService;
import com.securescan.securescan.service.SastService;
import com.securescan.securescan.service.VulnerabilityService;
import com.securescan.securescan.util.LanguageDetector;
import jakarta.validation.Valid;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/sast")
public class SastController {

    private final FileStorageService fileStorage;
    private final SastService sastService;
    private final VulnerabilityService vulnerabilityService;
    private final UploadedFileRepository uploadRepository;

    public SastController(FileStorageService fileStorage, SastService sastService,
                          VulnerabilityService vulnerabilityService, UploadedFileRepository uploadRepository) {
        this.fileStorage = fileStorage;
        this.sastService = sastService;
        this.vulnerabilityService = vulnerabilityService;
        this.uploadRepository = uploadRepository;
    }

    @GetMapping("/languages")
    public Map<String, Object> languages() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("languages", LanguageDetector.SUPPORTED);
        result.put("extensions", LanguageDetector.ALLOWED_EXTENSIONS);
        result.put("analysis", "Bounded rule-based pattern matching; no code execution.");
        return result;
    }

    @PostMapping(value = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public UploadedFile upload(@RequestParam("file") MultipartFile file,
                               @RequestParam(required = false) String language) {
        return fileStorage.store(file, language);
    }

    @PostMapping(value = "/scan", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public Scan scanFile(@RequestParam("file") MultipartFile file,
                         @RequestParam(required = false) String projectName,
                         @RequestParam(required = false) String language) {
        UploadedFile upload = fileStorage.store(file, language);
        return sastService.scanUpload(upload.getId(), projectName);
    }

    @PostMapping("/scan/uploaded")
    public Scan scanUploaded(@Valid @RequestBody Requests.SastScanRequest request) {
        return sastService.scanUpload(request.uploadId(), request.projectName());
    }

    @GetMapping("/uploads")
    public List<UploadedFile> uploads() {
        return uploadRepository.findAllByOrderByUploadDateDesc();
    }

    @GetMapping("/scans/{scanId}/vulnerabilities")
    public List<Vulnerability> scanVulnerabilities(@PathVariable Long scanId) {
        return vulnerabilityService.search(null, null, null, null, scanId, null);
    }

    @GetMapping("/vulnerabilities/{reference}")
    public Vulnerability vulnerability(@PathVariable String reference) {
        return vulnerabilityService.get(reference);
    }
}
