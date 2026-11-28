package com.securescan.securescan.controller;

import com.securescan.securescan.dto.Requests;
import com.securescan.securescan.exception.ApiException;
import com.securescan.securescan.model.Remediation;
import com.securescan.securescan.service.RemediationService;
import jakarta.validation.Valid;
import org.springframework.core.io.PathResource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.file.Files;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/remediation")
public class RemediationController {

    private final RemediationService service;

    public RemediationController(RemediationService service) {
        this.service = service;
    }

    @PostMapping("/generate")
    public Remediation generate(@Valid @RequestBody Requests.RemediationRequest request,
                                @RequestParam(required = false) Long uploadId) {
        return service.generate(request.vulnerabilityId(), uploadId);
    }

    @GetMapping
    public List<Remediation> list() {
        return service.list();
    }

    @GetMapping("/vulnerability/{reference}")
    public Remediation forVulnerability(@PathVariable String reference) {
        return service.getForVulnerability(reference);
    }

    @PostMapping("/{id}/approve")
    public Remediation approve(@PathVariable Long id) {
        return service.approve(id);
    }

    @PostMapping("/{id}/reject")
    public Remediation reject(@PathVariable Long id) {
        return service.reject(id);
    }

    @GetMapping("/{id}/download")
    public ResponseEntity<byte[]> download(@PathVariable Long id) {
        try {
            java.nio.file.Path file = service.patchFile(id);
            String name = service.list().stream()
                    .filter(r -> r.getId().equals(id))
                    .findFirst()
                    .map(Remediation::getPatchFileName)
                    .orElse("fixed-source.txt");
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + name + "\"")
                    .contentType(MediaType.TEXT_PLAIN)
                    .body(Files.readAllBytes(file));
        } catch (ApiException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new ApiException(org.springframework.http.HttpStatus.INTERNAL_SERVER_ERROR,
                    "Patch could not be downloaded: " + ex.getMessage());
        }
    }

    @GetMapping("/{id}/diff")
    public Map<String, Object> diff(@PathVariable Long id) {
        Remediation remediation = service.list().stream()
                .filter(r -> r.getId().equals(id))
                .findFirst()
                .orElseThrow(() -> ApiException.notFound("Remediation not found: " + id));
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("remediationId", remediation.getId());
        result.put("originalCode", remediation.getOriginalCode());
        result.put("correctedCode", remediation.getCorrectedCode());
        result.put("autoPatched", remediation.isAutoPatched());
        return result;
    }
}
