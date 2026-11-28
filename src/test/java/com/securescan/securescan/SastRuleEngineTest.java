package com.securescan.securescan;

import com.securescan.securescan.scanner.SastRuleEngine;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SastRuleEngineTest {

    private final SastRuleEngine engine = new SastRuleEngine();

    @Test
    void detectsSqlInjectionHardcodedSecretAndWeakHash() {
        String source = """
                public class Demo {
                  static final String PASSWORD = "admin12345";
                  void load(String user) {
                    String sql = "SELECT * FROM users WHERE name = '" + user + "'";
                    MessageDigest.getInstance("MD5");
                  }
                }
                """;
        List<SastRuleEngine.Finding> findings = engine.analyze("Demo.java", "java", source);
        assertFalse(findings.isEmpty());
        assertTrue(findings.stream().anyMatch(f -> f.ruleKey().equals("SQLI_STRING_CONCAT")),
                () -> "Expected SQL injection finding, got " + findings.stream().map(SastRuleEngine.Finding::ruleKey).toList());
        assertTrue(findings.stream().anyMatch(f -> f.ruleKey().equals("HARDCODED_PASSWORD")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleKey().equals("WEAK_HASH")));
        assertTrue(findings.stream().anyMatch(f -> f.lineNumber() == 4));
    }

    @Test
    void detectsBrowserAndPythonPatterns() {
        List<SastRuleEngine.Finding> js = engine.analyze("app.js", "javascript",
                "element.innerHTML = userInput;\nconst apiKey = \"sk-abcdefghijklmnopqrstuvwxyz\";");
        assertTrue(js.stream().anyMatch(f -> f.ruleKey().equals("XSS_INNER_HTML")));
        assertTrue(js.stream().anyMatch(f -> f.ruleKey().equals("API_KEY_EXPOSURE")));

        List<SastRuleEngine.Finding> py = engine.analyze("auth.py", "python",
                "hash = hashlib.md5(password.encode())\nreturn pickle.loads(blob)");
        assertTrue(py.stream().anyMatch(f -> f.ruleKey().equals("WEAK_HASH")));
        assertTrue(py.stream().anyMatch(f -> f.ruleKey().equals("INSECURE_DESERIALIZATION")));
    }

    @Test
    void ignoresCommentsAndSafeCode() {
        String commented = "// String sql = \"SELECT * FROM t WHERE a = '\" + input + \"'\";\n"
                + "String sql = \"SELECT * FROM t WHERE a = ?\";";
        List<SastRuleEngine.Finding> findings = engine.analyze("Safe.java", "java", commented);
        assertTrue(findings.stream().noneMatch(f -> f.ruleKey().startsWith("SQLI")),
                () -> "Should not flag comments or parameterized SQL: " + findings);
    }

    @Test
    void deserializationRuleRequiresAnActualSinkNotOnlyAnImport() {
        String importOnly = "import java.io.ObjectInputStream;\n"
                + "class Safe { ObjectInputStream stream; }";
        assertTrue(engine.analyze("Safe.java", "java", importOnly).stream()
                .noneMatch(f -> f.ruleKey().equals("INSECURE_DESERIALIZATION")));

        String actualSink = "import java.io.ObjectInputStream;\n"
                + "Object value = new ObjectInputStream(input).readObject();";
        assertTrue(engine.analyze("Unsafe.java", "java", actualSink).stream()
                .anyMatch(f -> f.ruleKey().equals("INSECURE_DESERIALIZATION")));
    }
}
