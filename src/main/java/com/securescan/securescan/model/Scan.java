package com.securescan.securescan.model;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "scans", indexes = @Index(name = "idx_scan_created", columnList = "started_at"))
public class Scan {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Enums.ScanType type;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Enums.ScanStatus status = Enums.ScanStatus.PENDING;

    @Column(nullable = false, length = 1024)
    private String target;

    @Column(length = 255)
    private String label;

    @Column(nullable = false)
    private boolean demo = false;

    private LocalDateTime startedAt;
    private LocalDateTime completedAt;

    private Integer vulnerabilityCount = 0;
    private Long durationMs;

    @Column(length = 1000)
    private String summary;

    @Column(length = 2000)
    private String errorMessage;

    @PrePersist
    void onCreate() {
        if (startedAt == null) {
            startedAt = LocalDateTime.now();
        }
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public Enums.ScanType getType() {
        return type;
    }

    public void setType(Enums.ScanType type) {
        this.type = type;
    }

    public Enums.ScanStatus getStatus() {
        return status;
    }

    public void setStatus(Enums.ScanStatus status) {
        this.status = status;
    }

    public String getTarget() {
        return target;
    }

    public void setTarget(String target) {
        this.target = target;
    }

    public String getLabel() {
        return label;
    }

    public void setLabel(String label) {
        this.label = label;
    }

    public boolean isDemo() {
        return demo;
    }

    public void setDemo(boolean demo) {
        this.demo = demo;
    }

    public LocalDateTime getStartedAt() {
        return startedAt;
    }

    public void setStartedAt(LocalDateTime startedAt) {
        this.startedAt = startedAt;
    }

    public LocalDateTime getCompletedAt() {
        return completedAt;
    }

    public void setCompletedAt(LocalDateTime completedAt) {
        this.completedAt = completedAt;
    }

    public Integer getVulnerabilityCount() {
        return vulnerabilityCount;
    }

    public void setVulnerabilityCount(Integer vulnerabilityCount) {
        this.vulnerabilityCount = vulnerabilityCount;
    }

    public Long getDurationMs() {
        return durationMs;
    }

    public void setDurationMs(Long durationMs) {
        this.durationMs = durationMs;
    }

    public String getSummary() {
        return summary;
    }

    public void setSummary(String summary) {
        this.summary = summary;
    }

    public String getErrorMessage() {
        return errorMessage;
    }

    public void setErrorMessage(String errorMessage) {
        this.errorMessage = errorMessage;
    }

    @JsonProperty("progress")
    public int getProgress() {
        return switch (status) {
            case PENDING -> 5;
            case RUNNING -> 45;
            case COMPLETED -> 100;
            case FAILED, CANCELLED -> 100;
        };
    }
}
