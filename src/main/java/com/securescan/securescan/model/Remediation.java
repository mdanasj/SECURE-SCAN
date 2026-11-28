package com.securescan.securescan.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "remediations")
public class Remediation {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "vulnerability_id", nullable = false, unique = true)
    @JsonIgnore
    private Vulnerability vulnerability;

    @Lob
    @Column(length = 20000)
    private String originalCode;

    @Lob
    @Column(length = 20000)
    private String correctedCode;

    @Lob
    @Column(length = 20000)
    private String explanation;

    @Lob
    @Column(length = 20000)
    private String securityImprovement;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Enums.RemediationStatus status = Enums.RemediationStatus.PENDING;

    @Column(nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    private LocalDateTime approvedAt;

    @Column(length = 255)
    private String patchFileName;

    @Column(length = 64)
    private String engine = "RULE_BASED_V1";

    @Column(nullable = false)
    private boolean autoPatched = false;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public Vulnerability getVulnerability() {
        return vulnerability;
    }

    public void setVulnerability(Vulnerability vulnerability) {
        this.vulnerability = vulnerability;
    }

    @JsonProperty("vulnerabilityId")
    public Long getVulnerabilityId() {
        return vulnerability == null ? null : vulnerability.getId();
    }

    @JsonProperty("vulnerabilityName")
    public String getVulnerabilityName() {
        return vulnerability == null ? null : vulnerability.getName();
    }

    @JsonProperty("severity")
    public Enums.Severity getSeverity() {
        return vulnerability == null ? null : vulnerability.getSeverity();
    }

    @JsonProperty("affectedFile")
    public String getAffectedFile() {
        return vulnerability == null ? null : vulnerability.getAffectedFile();
    }

    public String getOriginalCode() {
        return originalCode;
    }

    public void setOriginalCode(String originalCode) {
        this.originalCode = originalCode;
    }

    public String getCorrectedCode() {
        return correctedCode;
    }

    public void setCorrectedCode(String correctedCode) {
        this.correctedCode = correctedCode;
    }

    public String getExplanation() {
        return explanation;
    }

    public void setExplanation(String explanation) {
        this.explanation = explanation;
    }

    public String getSecurityImprovement() {
        return securityImprovement;
    }

    public void setSecurityImprovement(String securityImprovement) {
        this.securityImprovement = securityImprovement;
    }

    public Enums.RemediationStatus getStatus() {
        return status;
    }

    public void setStatus(Enums.RemediationStatus status) {
        this.status = status;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public LocalDateTime getApprovedAt() {
        return approvedAt;
    }

    public void setApprovedAt(LocalDateTime approvedAt) {
        this.approvedAt = approvedAt;
    }

    public String getPatchFileName() {
        return patchFileName;
    }

    public void setPatchFileName(String patchFileName) {
        this.patchFileName = patchFileName;
    }

    public String getEngine() {
        return engine;
    }

    public void setEngine(String engine) {
        this.engine = engine;
    }

    public boolean isAutoPatched() {
        return autoPatched;
    }

    public void setAutoPatched(boolean autoPatched) {
        this.autoPatched = autoPatched;
    }
}
