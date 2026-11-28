package com.securescan.securescan;

import com.securescan.securescan.model.Enums;
import com.securescan.securescan.model.Vulnerability;
import com.securescan.securescan.remediation.RemediationEngine;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class RemediationEngineTest {

    private final RemediationEngine engine = new RemediationEngine();

    private Vulnerability vulnerability(String ruleKey, String language) {
        Vulnerability v = new Vulnerability();
        v.setRuleKey(ruleKey);
        v.setLanguage(language);
        v.setName("Test finding");
        v.setRecommendation("Use safe APIs");
        v.setCategory("Injection");
        return v;
    }

    @Test
    void rewritesStringConcatenationIntoPreparedStatement() {
        String original = "String sql = \"SELECT * FROM users WHERE name = '\" + user + \"'\";";
        RemediationEngine.Result result = engine.generate(vulnerability("SQLI_STRING_CONCAT", "java"), original);
        assertTrue(result.autoPatched());
        assertTrue(result.correctedCode().contains("PreparedStatement"));
        assertTrue(result.correctedCode().contains("setString(1"));
        assertFalse(result.correctedCode().contains("+ user"));
    }

    @Test
    void replacesHardcodedPasswordWithEnvironmentLookup() {
        String original = "static final String PASSWORD = \"admin12345\";";
        RemediationEngine.Result result = engine.generate(vulnerability("HARDCODED_PASSWORD", "java"), original);
        assertTrue(result.autoPatched());
        assertTrue(result.correctedCode().contains("System.getenv(\"APP_SECRET\")"));
    }

    @Test
    void returnsGuidanceWhenNoSafeRewriteExists() {
        String original = "EXEC('SELECT * FROM users WHERE name = ' + @name);";
        RemediationEngine.Result result = engine.generate(vulnerability("UNKNOWN_RULE", "sql"), original);
        assertFalse(result.autoPatched());
        assertTrue(result.correctedCode().contains("SecureScan remediation guidance"));
        assertTrue(result.correctedCode().contains(original));
    }
}
