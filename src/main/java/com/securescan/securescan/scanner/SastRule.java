package com.securescan.securescan.scanner;

import com.securescan.securescan.model.Enums;

import java.util.Set;
import java.util.regex.Pattern;

/**
 * A static analysis rule. Rules are intentionally explicit and documented: this is
 * pattern-based detection, not a claim of comprehensive taint analysis.
 */
public record SastRule(
        String key,
        String name,
        Enums.Severity severity,
        String category,
        Set<String> languages,
        Pattern pattern,
        boolean multiline,
        String description,
        String risk,
        String recommendation,
        String cwe,
        String owasp
) {
    public static final Set<String> ALL = Set.of("java", "python", "javascript", "php", "sql", "html", "properties");

    public static SastRule of(String key, String name, Enums.Severity severity, String category,
                              Set<String> languages, String regex, String description, String risk,
                              String recommendation, String cwe, String owasp) {
        return new SastRule(key, name, severity, category, languages, Pattern.compile(regex, Pattern.CASE_INSENSITIVE),
                false, description, risk, recommendation, cwe, owasp);
    }

    public static SastRule multiline(String key, String name, Enums.Severity severity, String category,
                                     Set<String> languages, String regex, String description, String risk,
                                     String recommendation, String cwe, String owasp) {
        return new SastRule(key, name, severity, category, languages,
                Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.DOTALL),
                true, description, risk, recommendation, cwe, owasp);
    }
}
