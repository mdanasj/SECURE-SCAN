package com.securescan.securescan.controller;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    @GetMapping("/me")
    public Map<String, Object> me(Authentication authentication) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("username", authentication == null ? null : authentication.getName());
        result.put("authenticated", authentication != null && authentication.isAuthenticated());
        result.put("roles", authentication == null ? java.util.List.of()
                : authentication.getAuthorities().stream().map(Object::toString).toList());
        return result;
    }
}
