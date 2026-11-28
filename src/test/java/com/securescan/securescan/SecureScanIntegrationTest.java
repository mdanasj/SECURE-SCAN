package com.securescan.securescan;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:securescan-test;DB_CLOSE_DELAY=-1",
        "securescan.storage.upload-dir=./target/test-storage/uploads",
        "securescan.storage.extract-dir=./target/test-storage/extracted",
        "securescan.storage.report-dir=./target/test-storage/reports"
})
class SecureScanIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    @Order(1)
    void authenticationAndPublicDemoOverview() throws Exception {
        mockMvc.perform(get("/api/auth/me").header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("admin"));

        mockMvc.perform(get("/api/demo/overview"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.demoUploadId").exists())
                .andExpect(jsonPath("$.disclaimer").exists());

        mockMvc.perform(get("/api/dashboard/stats"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @Order(2)
    void demoSastScanFindsVulnerabilitiesAndGeneratesRemediation() throws Exception {
        MvcResult scanResult = mockMvc.perform(post("/api/demo/sast-scan").header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMPLETED"))
                .andReturn();
        JsonNode scan = objectMapper.readTree(scanResult.getResponse().getContentAsString());
        long scanId = scan.get("id").asLong();
        assertTrue(scan.get("vulnerabilityCount").asInt() > 5, "Demo scan should detect several findings");

        MvcResult findingsResult = mockMvc.perform(get("/api/sast/scans/{id}/vulnerabilities", scanId)
                        .header("Authorization", basic()))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode findings = objectMapper.readTree(findingsResult.getResponse().getContentAsString());
        assertTrue(findings.size() > 5);
        String vulnId = findings.get(0).get("vulnId").asText();
        assertNotNull(findings.get(0).get("lineNumber"));

        MvcResult remediationResult = mockMvc.perform(post("/api/remediation/generate")
                        .header("Authorization", basic())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"vulnerabilityId\":\"" + vulnId + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.correctedCode").exists())
                .andReturn();
        JsonNode remediation = objectMapper.readTree(remediationResult.getResponse().getContentAsString());
        long remediationId = remediation.get("id").asLong();

        mockMvc.perform(post("/api/remediation/{id}/approve", remediationId)
                        .header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"));

        // Regression: derived vulnerability fields must serialize after the session closes.
        mockMvc.perform(get("/api/remediation").header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].vulnerabilityName").exists())
                .andExpect(jsonPath("$[0].affectedFile").exists());

        mockMvc.perform(get("/api/remediation/vulnerability/{reference}", vulnId)
                        .header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"));

        mockMvc.perform(get("/api/remediation/{id}/download", remediationId)
                        .header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition",
                        org.hamcrest.Matchers.containsString("attachment")));

        mockMvc.perform(get("/api/vulnerabilities/{id}", vulnId).header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("IN_PROGRESS"));
    }

    @Test
    @Order(3)
    void reportsAndStatsWork() throws Exception {
        MvcResult scans = mockMvc.perform(get("/api/scans").header("Authorization", basic()))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode scansJson = objectMapper.readTree(scans.getResponse().getContentAsString());
        long scanId = scansJson.get(0).get("id").asLong();

        MvcResult pdf = mockMvc.perform(get("/api/reports/{id}/pdf", scanId)
                        .header("Authorization", basic()))
                .andExpect(status().isOk())
                .andReturn();
        String pdfContent = new String(pdf.getResponse().getContentAsByteArray(), 0, 4);
        assertEquals("%PDF", pdfContent);

        MvcResult csv = mockMvc.perform(get("/api/reports/{id}/csv", scanId)
                        .header("Authorization", basic()))
                .andExpect(status().isOk())
                .andReturn();
        assertTrue(csv.getResponse().getContentAsString().contains("Vulnerability ID"));

        mockMvc.perform(get("/api/vulnerabilities/stats").header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.securityScore").exists())
                .andExpect(jsonPath("$.severityDistribution.CRITICAL").exists());
    }

    @Test
    @Order(4)
    void dastTargetValidationAndPolicy() throws Exception {
        mockMvc.perform(post("/api/dast/validate")
                        .header("Authorization", basic())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"target\":\"http://localhost:8080/demo-target/vulnerable\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(true))
                .andExpect(jsonPath("$.demoTarget").value(true));

        mockMvc.perform(get("/api/dast/policy").header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorizationRequired").value(true));
    }

    @Test
    @Order(5)
    void scanDeletionAndDemoResetKeepTheBundledDemoUploadAvailable() throws Exception {
        MvcResult scanResult = mockMvc.perform(post("/api/demo/sast-scan").header("Authorization", basic()))
                .andExpect(status().isOk())
                .andReturn();
        long scanId = objectMapper.readTree(scanResult.getResponse().getContentAsString()).get("id").asLong();

        mockMvc.perform(delete("/api/scans/{id}", scanId).header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
        mockMvc.perform(get("/api/scans/{id}", scanId).header("Authorization", basic()))
                .andExpect(status().isNotFound());

        mockMvc.perform(post("/api/demo/reset").header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deletedScans").value(
                        org.hamcrest.Matchers.greaterThanOrEqualTo(1)));

        // The bundled upload must survive deletion/reset so the guided demo can be repeated.
        mockMvc.perform(post("/api/demo/sast-scan").header("Authorization", basic()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMPLETED"));
    }

    private String basic() {
        return "Basic " + java.util.Base64.getEncoder().encodeToString("admin:SecureScan2026!".getBytes());
    }
}
