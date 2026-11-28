package com.securescan.securescan.dto;

import com.securescan.securescan.model.Enums;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public final class Requests {

    private Requests() {
    }

    public record DastScanRequest(
            @NotBlank(message = "Target URL is required") String target,
            String label,
            boolean authorized
    ) {
    }

    public record TargetValidationRequest(@NotBlank(message = "Target URL is required") String target) {
    }

    public record SastScanRequest(
            Long uploadId,
            String language,
            String projectName,
            boolean demo
    ) {
    }

    public record StatusUpdateRequest(
            @NotNull(message = "Status is required") Enums.VulnerabilityStatus status
    ) {
    }

    public record RemediationRequest(@NotBlank(message = "Vulnerability ID is required") String vulnerabilityId) {
    }
}
