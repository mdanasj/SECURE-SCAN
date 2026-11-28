package com.securescan.securescan.controller;

import com.securescan.securescan.service.ReportService;
import com.securescan.securescan.service.ScanService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.util.Map;

@RestController
@RequestMapping("/api/reports")
public class ReportController {

    private final ReportService reportService;
    private final ScanService scanService;

    public ReportController(ReportService reportService, ScanService scanService) {
        this.reportService = reportService;
        this.scanService = scanService;
    }

    @GetMapping("/{scanId}/summary")
    public Map<String, Object> summary(@PathVariable Long scanId) {
        return Map.of(
                "scan", scanService.get(scanId),
                "pdfUrl", "/api/reports/" + scanId + "/pdf",
                "csvUrl", "/api/reports/" + scanId + "/csv");
    }

    @GetMapping("/{scanId}/pdf")
    public ResponseEntity<byte[]> pdf(@PathVariable Long scanId) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"securescan-report-" + scanId + ".pdf\"")
                .contentType(MediaType.APPLICATION_PDF)
                .body(reportService.pdf(scanId));
    }

    @GetMapping("/{scanId}/csv")
    public ResponseEntity<byte[]> csv(@PathVariable Long scanId) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"securescan-report-" + scanId + ".csv\"")
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .body(reportService.csv(scanId).getBytes(StandardCharsets.UTF_8));
    }
}
