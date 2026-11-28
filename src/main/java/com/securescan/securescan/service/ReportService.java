package com.securescan.securescan.service;

import com.securescan.securescan.exception.ApiException;
import com.securescan.securescan.model.Enums;
import com.securescan.securescan.model.Scan;
import com.securescan.securescan.model.Vulnerability;
import com.securescan.securescan.repository.VulnerabilityRepository;
import com.lowagie.text.*;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfWriter;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/** Generates professional, self-contained PDF and CSV security reports. */
@Service
public class ReportService {

    private static final DateTimeFormatter FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final ScanService scanService;
    private final VulnerabilityRepository vulnerabilityRepository;

    public ReportService(ScanService scanService, VulnerabilityRepository vulnerabilityRepository) {
        this.scanService = scanService;
        this.vulnerabilityRepository = vulnerabilityRepository;
    }

    @Transactional(readOnly = true)
    public byte[] pdf(Long scanId) {
        Scan scan = scanService.get(scanId);
        List<Vulnerability> findings = vulnerabilityRepository.findByScanIdOrderByLineNumberAsc(scanId);
        Map<String, Object> summary = summarize(scan, findings);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            Document document = new Document(PageSize.A4, 40, 40, 45, 45);
            PdfWriter.getInstance(document, out);
            document.open();

            Font titleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 20, new Color(20, 45, 75));
            Font sectionFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 13, new Color(0, 130, 160));
            Font bodyFont = FontFactory.getFont(FontFactory.HELVETICA, 9, Color.DARK_GRAY);
            Font smallFont = FontFactory.getFont(FontFactory.HELVETICA, 8, Color.GRAY);

            Paragraph title = new Paragraph("SecureScan Security Assessment Report", titleFont);
            title.setSpacingAfter(6);
            document.add(title);
            document.add(new Paragraph("Application / target: " + scan.getTarget(), bodyFont));
            document.add(new Paragraph("Generated: " + java.time.LocalDateTime.now().format(FORMATTER), smallFont));
            document.add(new Paragraph(" "));

            document.add(new Paragraph("1. Scan information", sectionFont));
            PdfPTable info = new PdfPTable(2);
            info.setWidthPercentage(100);
            info.setSpacingAfter(10);
            addRow(info, "Scan ID", "SS-" + String.format("%04d", scan.getId()), true);
            addRow(info, "Scan type", scan.getType().name(), false);
            addRow(info, "Status", scan.getStatus().name(), false);
            addRow(info, "Started", scan.getStartedAt() == null ? "-" : scan.getStartedAt().format(FORMATTER), false);
            addRow(info, "Completed", scan.getCompletedAt() == null ? "-" : scan.getCompletedAt().format(FORMATTER), false);
            addRow(info, "Duration", scan.getDurationMs() == null ? "-" : scan.getDurationMs() + " ms", false);
            addRow(info, "Environment", scan.isDemo() ? "DEMO ENVIRONMENT - intentionally vulnerable sample"
                    : "Real scan target", false);
            document.add(info);

            document.add(new Paragraph("2. Findings summary", sectionFont));
            PdfPTable summaryTable = new PdfPTable(2);
            summaryTable.setWidthPercentage(100);
            summaryTable.setSpacingAfter(10);
            addRow(summaryTable, "Total detected vulnerabilities", String.valueOf(findings.size()), true);
            addRow(summaryTable, "SAST findings", String.valueOf(summary.get("sastFindings")), false);
            addRow(summaryTable, "DAST findings", String.valueOf(summary.get("dastFindings")), false);
            addRow(summaryTable, "Fixed", String.valueOf(summary.get("fixed")), false);
            addRow(summaryTable, "Remaining (open / in progress / accepted)", String.valueOf(summary.get("remaining")), false);
            addRow(summaryTable, "Security score (heuristic)", summary.get("securityScore") + " / 100", false);
            document.add(summaryTable);

            document.add(new Paragraph("3. Severity distribution", sectionFont));
            PdfPTable severityTable = new PdfPTable(2);
            severityTable.setWidthPercentage(100);
            severityTable.setSpacingAfter(10);
            @SuppressWarnings("unchecked")
            Map<String, Long> distribution = (Map<String, Long>) summary.get("severityDistribution");
            distribution.forEach((key, value) -> addRow(severityTable, key, String.valueOf(value),
                    key.equals("CRITICAL")));
            document.add(severityTable);

            document.add(new Paragraph("4. Detailed findings", sectionFont));
            if (findings.isEmpty()) {
                document.add(new Paragraph("No vulnerabilities were detected in this scan.", bodyFont));
            }
            for (int i = 0; i < findings.size(); i++) {
                Vulnerability v = findings.get(i);
                Paragraph heading = new Paragraph((i + 1) + ". [" + v.getSeverity() + "] " + v.getName()
                        + " (" + v.getVulnId() + ")", FontFactory.getFont(FontFactory.HELVETICA_BOLD, 10));
                heading.setSpacingBefore(8);
                heading.setSpacingAfter(3);
                document.add(heading);
                document.add(new Paragraph("Location: " + location(v), smallFont));
                document.add(new Paragraph("Description: " + nullToEmpty(v.getDescription()), bodyFont));
                document.add(new Paragraph("Risk: " + nullToEmpty(v.getRisk()), bodyFont));
                document.add(new Paragraph("Recommendation: " + nullToEmpty(v.getRecommendation()), bodyFont));
                document.add(new Paragraph("References: " + nullToEmpty(v.getCwe()) + " | "
                        + nullToEmpty(v.getOwasp()) + " | Status: " + v.getStatus(), smallFont));
            }

            document.add(new Paragraph(" "));
            document.add(new Paragraph("5. Prioritized security recommendations", sectionFont));
            List<String> recommendations = findings.stream()
                    .sorted((a, b) -> Integer.compare(rank(a.getSeverity()), rank(b.getSeverity())))
                    .map(v -> "- " + v.getName() + ": " + nullToEmpty(v.getRecommendation()))
                    .distinct()
                    .limit(12)
                    .collect(Collectors.toList());
            if (recommendations.isEmpty()) {
                document.add(new Paragraph("- Maintain current controls and repeat scans regularly.", bodyFont));
            } else {
                recommendations.forEach(text -> document.add(new Paragraph(text, bodyFont)));
            }
            document.add(new Paragraph(" "));
            document.add(new Paragraph("Generated by SecureScan. Rule-based analysis: findings require human review.",
                    smallFont));
            document.close();
            return out.toByteArray();
        } catch (Exception ex) {
            throw ApiException.notFound("Could not generate PDF report: " + ex.getMessage());
        }
    }

    @Transactional(readOnly = true)
    public String csv(Long scanId) {
        Scan scan = scanService.get(scanId);
        List<Vulnerability> findings = vulnerabilityRepository.findByScanIdOrderByLineNumberAsc(scanId);
        StringBuilder csv = new StringBuilder();
        csv.append("Scan ID,Scan Type,Target,Generated,Vulnerability ID,Name,Severity,Source,Location,")
                .append("Line,Status,Description,Risk,Recommendation,CWE,OWASP\n");
        String generated = java.time.LocalDateTime.now().format(FORMATTER);
        if (findings.isEmpty()) {
            csv.append(csvRow(scan, generated, null, "No findings", "INFO", scan.getType().name(), "", "",
                    "", "", "", "", "", ""));
        }
        for (Vulnerability v : findings) {
            csv.append(csvRow(scan, generated, v.getVulnId(), v.getName(), v.getSeverity().name(),
                    v.getSource().name(), location(v), v.getLineNumber() == null ? "" : String.valueOf(v.getLineNumber()),
                    v.getStatus().name(), v.getDescription(), v.getRisk(), v.getRecommendation(),
                    v.getCwe(), v.getOwasp()));
        }
        return csv.toString();
    }

    private String csvRow(Scan scan, String generated, String id, String name, String severity, String source,
                          String location, String line, String status, String description, String risk,
                          String recommendation, String cwe, String owasp) {
        return String.join(",",
                escape("SS-" + String.format("%04d", scan.getId())),
                escape(scan.getType().name()), escape(scan.getTarget()), escape(generated),
                escape(id), escape(name), escape(severity), escape(source), escape(location), escape(line),
                escape(status), escape(description), escape(risk), escape(recommendation), escape(cwe),
                escape(owasp)) + "\n";
    }

    private Map<String, Object> summarize(Scan scan, List<Vulnerability> findings) {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("sastFindings", findings.stream()
                .filter(v -> v.getSource() == Enums.DetectionSource.SAST).count());
        summary.put("dastFindings", findings.stream()
                .filter(v -> v.getSource() == Enums.DetectionSource.DAST).count());
        summary.put("fixed", findings.stream()
                .filter(v -> v.getStatus() == Enums.VulnerabilityStatus.FIXED).count());
        summary.put("remaining", findings.stream()
                .filter(v -> v.getStatus() != Enums.VulnerabilityStatus.FIXED).count());
        Map<String, Long> distribution = new LinkedHashMap<>();
        for (Enums.Severity severity : Enums.Severity.values()) {
            distribution.put(severity.name(), findings.stream()
                    .filter(v -> v.getSeverity() == severity).count());
        }
        summary.put("severityDistribution", distribution);
        long weighted = findings.stream().mapToLong(v -> switch (v.getSeverity()) {
            case CRITICAL -> 12;
            case HIGH -> 6;
            case MEDIUM -> 3;
            case LOW -> 1;
            case INFO -> 0;
        }).sum();
        summary.put("securityScore", Math.max(0, 100 - weighted));
        return summary;
    }

    private static void addRow(PdfPTable table, String label, String value, boolean header) {
        Font font = FontFactory.getFont(FontFactory.HELVETICA, 9, header ? Color.WHITE : Color.DARK_GRAY);
        PdfPCell labelCell = new PdfPCell(new Phrase(label, font));
        labelCell.setBackgroundColor(header ? new Color(15, 95, 125) : new Color(238, 246, 250));
        labelCell.setPadding(5);
        PdfPCell valueCell = new PdfPCell(new Phrase(value == null ? "" : value, font));
        valueCell.setBackgroundColor(header ? new Color(15, 95, 125) : Color.WHITE);
        valueCell.setPadding(5);
        table.addCell(labelCell);
        table.addCell(valueCell);
    }

    private static int rank(Enums.Severity severity) {
        return switch (severity) {
            case CRITICAL -> 0;
            case HIGH -> 1;
            case MEDIUM -> 2;
            case LOW -> 3;
            case INFO -> 4;
        };
    }

    private static String location(Vulnerability v) {
        if (v.getSource() == Enums.DetectionSource.DAST) {
            return nullToEmpty(v.getTargetUrl());
        }
        return nullToEmpty(v.getAffectedFile()) + (v.getLineNumber() == null ? "" : ":" + v.getLineNumber());
    }

    private static String escape(String value) {
        if (value == null) {
            return "";
        }
        return "\"" + value.replace("\"", "\"\"").replace("\r", " ").replace("\n", " ") + "\"";
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value.replace("\r", " ").replace("\n", " ");
    }
}
