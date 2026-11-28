package com.securescan.securescan;

import com.securescan.securescan.config.AppProperties;
import com.securescan.securescan.exception.ApiException;
import com.securescan.securescan.util.TargetValidator;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class TargetValidatorTest {

    private final TargetValidator validator = new TargetValidator(new AppProperties());

    @Test
    void allowsBundledDemoTarget() {
        var result = validator.validate("http://localhost:8080/demo-target/vulnerable");
        assertTrue(result.demoTarget());
        assertTrue(result.note().contains("Authorized"));
    }

    @Test
    void blocksOtherLocalhostPaths() {
        assertThrows(ApiException.class, () -> validator.validate("http://127.0.0.1:8080/admin"));
    }

    @Test
    void blocksUnsupportedSchemesAndCredentials() {
        assertThrows(ApiException.class, () -> validator.validate("ftp://example.com"));
        assertThrows(ApiException.class, () -> validator.validate("http://user:pass@example.com"));
    }

    @Test
    void acceptsPublicHttpsTargetSyntax() {
        var result = validator.validate("https://93.184.216.34/app");
        assertFalse(result.demoTarget());
        assertEquals("https://93.184.216.34/app", result.normalizedUrl());
    }
}
