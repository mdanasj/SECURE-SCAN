package com.securescan.securescan.controller;

import com.securescan.securescan.model.Enums;
import com.securescan.securescan.model.Scan;
import com.securescan.securescan.service.ScanService;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/scans")
public class ScanController {

    private final ScanService scanService;

    public ScanController(ScanService scanService) {
        this.scanService = scanService;
    }

    @GetMapping
    public List<Scan> list(@RequestParam(required = false) Enums.ScanType type,
                           @RequestParam(required = false) Enums.ScanStatus status,
                           @RequestParam(required = false) Boolean demo) {
        return scanService.list(type, status, demo);
    }

    @GetMapping("/{id}")
    public Scan detail(@PathVariable Long id) {
        return scanService.get(id);
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> delete(@PathVariable Long id) {
        scanService.delete(id);
        return Map.of("deleted", true, "scanId", id);
    }
}
