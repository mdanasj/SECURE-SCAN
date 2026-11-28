package com.securescan.securescan.service;

import com.securescan.securescan.exception.ApiException;
import com.securescan.securescan.model.Enums;
import com.securescan.securescan.model.Scan;
import com.securescan.securescan.repository.RemediationRepository;
import com.securescan.securescan.repository.ScanRepository;
import com.securescan.securescan.repository.UploadedFileRepository;
import com.securescan.securescan.repository.VulnerabilityRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class ScanService {

    private final ScanRepository scanRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final RemediationRepository remediationRepository;
    private final UploadedFileRepository uploadRepository;

    public ScanService(ScanRepository scanRepository, VulnerabilityRepository vulnerabilityRepository,
                       RemediationRepository remediationRepository, UploadedFileRepository uploadRepository) {
        this.scanRepository = scanRepository;
        this.vulnerabilityRepository = vulnerabilityRepository;
        this.remediationRepository = remediationRepository;
        this.uploadRepository = uploadRepository;
    }

    @Transactional(readOnly = true)
    public List<Scan> list(Enums.ScanType type, Enums.ScanStatus status, Boolean demo) {
        return scanRepository.findAllByOrderByStartedAtDesc().stream()
                .filter(s -> type == null || s.getType() == type)
                .filter(s -> status == null || s.getStatus() == status)
                .filter(s -> demo == null || s.isDemo() == demo)
                .toList();
    }

    @Transactional(readOnly = true)
    public Scan get(Long id) {
        return scanRepository.findById(id).orElseThrow(() -> ApiException.notFound("Scan not found: " + id));
    }

    @Transactional
    public void delete(Long id) {
        Scan scan = get(id);
        vulnerabilityRepository.findByScanIdOrderByLineNumberAsc(id).forEach(vulnerability ->
                remediationRepository.findByVulnerabilityId(vulnerability.getId())
                        .ifPresent(remediationRepository::delete));
        vulnerabilityRepository.deleteAll(vulnerabilityRepository.findByScanIdOrderByLineNumberAsc(id));
        // The bundled demo upload is shared by every demo scan; detach it before deleting the scan.
        uploadRepository.findByScanId(id).ifPresent(upload -> {
            if (upload.isDemo()) {
                upload.setScan(null);
                uploadRepository.save(upload);
            } else {
                uploadRepository.delete(upload);
            }
        });
        scanRepository.delete(scan);
    }
}
