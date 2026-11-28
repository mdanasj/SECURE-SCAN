package com.securescan.securescan.model;

public final class Enums {

    private Enums() {
    }

    public enum ScanType {
        SAST, DAST
    }

    public enum ScanStatus {
        PENDING, RUNNING, COMPLETED, FAILED, CANCELLED
    }

    public enum Severity {
        CRITICAL, HIGH, MEDIUM, LOW, INFO
    }

    public enum DetectionSource {
        SAST, DAST
    }

    public enum VulnerabilityStatus {
        OPEN, IN_PROGRESS, FIXED, ACCEPTED_RISK
    }

    public enum RemediationStatus {
        PENDING, APPROVED, REJECTED
    }
}
