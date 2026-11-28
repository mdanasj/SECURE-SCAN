package com.securescan.securescan.util;

import java.util.Locale;
import java.util.Set;

public final class LanguageDetector {

    private LanguageDetector() {
    }

    public static final Set<String> SUPPORTED = Set.of(
            "java", "python", "javascript", "php", "sql", "html", "properties");

    public static final Set<String> ALLOWED_EXTENSIONS = Set.of(
            "java", "py", "js", "jsx", "php", "sql", "html", "htm", "properties", "zip", "txt");

    public static String detect(String fileName) {
        if (fileName == null) {
            return null;
        }
        int dot = fileName.lastIndexOf('.');
        if (dot < 0 || dot == fileName.length() - 1) {
            return null;
        }
        return switch (fileName.substring(dot + 1).toLowerCase(Locale.ROOT)) {
            case "java" -> "java";
            case "py" -> "python";
            case "js", "jsx" -> "javascript";
            case "php" -> "php";
            case "sql" -> "sql";
            case "html", "htm" -> "html";
            case "properties" -> "properties";
            default -> null;
        };
    }

    public static String extension(String fileName) {
        if (fileName == null) {
            return "";
        }
        int dot = fileName.lastIndexOf('.');
        return dot < 0 ? "" : fileName.substring(dot + 1).toLowerCase(Locale.ROOT);
    }
}
