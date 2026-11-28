package com.securescan.securescan.controller;

import com.securescan.securescan.service.DemoService;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/demo")
public class DemoController {

    private final DemoService demoService;

    public DemoController(DemoService demoService) {
        this.demoService = demoService;
    }

    @GetMapping("/overview")
    public Map<String, Object> overview() {
        return demoService.overview();
    }

    @PostMapping("/sast-scan")
    public Object runSast() {
        return demoService.runSastDemo();
    }

    @PostMapping("/dast-scan")
    public Object runDast() {
        return demoService.runDastDemo();
    }

    @PostMapping("/reset")
    public Map<String, Object> reset() {
        return demoService.reset();
    }
}
