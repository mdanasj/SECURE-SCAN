package com.securescan.securescan.scanner;

import com.securescan.securescan.model.Enums;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.regex.Matcher;

/**
 * Rule-based static analyzer. It performs bounded, explainable pattern matching
 * over source text. It never executes source code.
 */
@Component
public class SastRuleEngine {

    public record Finding(
            String ruleKey,
            String name,
            Enums.Severity severity,
            String category,
            String language,
            String affectedFile,
            Integer lineNumber,
            String codeSnippet,
            String description,
            String risk,
            String recommendation,
            String cwe,
            String owasp
    ) {
    }

    private static final Set<String> WEB = Set.of("java", "javascript", "php", "python", "html", "properties");
    private static final Set<String> SQL_LANGS = Set.of("java", "javascript", "php", "python", "sql");
    private static final int MAX_FINDINGS_PER_RULE = 15;

    private final List<SastRule> rules = buildRules();

    public List<Finding> analyze(String relativeFileName, String language, String source) {
        String normalizedLanguage = language == null ? "unknown" : language.toLowerCase(Locale.ROOT);
        String[] lines = source.split("\\R", -1);
        String maskedSource = maskComments(source, normalizedLanguage);
        List<Finding> findings = new ArrayList<>();
        Map<String, Integer> perRuleCount = new HashMap<>();
        Set<String> seen = new HashSet<>();

        for (SastRule rule : rules) {
            if (!rule.languages().contains(normalizedLanguage)) {
                continue;
            }
            if (rule.multiline()) {
                Matcher matcher = rule.pattern().matcher(maskedSource);
                while (matcher.find() && perRuleCount.getOrDefault(rule.key(), 0) < MAX_FINDINGS_PER_RULE) {
                    int lineNumber = countLines(source, matcher.start());
                    String dedupeKey = rule.key() + ":" + lineNumber;
                    if (seen.add(dedupeKey)) {
                        String originalMatch = matcher.end() <= source.length()
                                ? source.substring(matcher.start(), matcher.end())
                                : matcher.group();
                        findings.add(toFinding(rule, normalizedLanguage, relativeFileName, lineNumber,
                                abbreviate(originalMatch.trim())));
                        perRuleCount.merge(rule.key(), 1, Integer::sum);
                    }
                }
            } else {
                for (int i = 0; i < lines.length; i++) {
                    if (perRuleCount.getOrDefault(rule.key(), 0) >= MAX_FINDINGS_PER_RULE) {
                        break;
                    }
                    String code = stripComment(lines[i], normalizedLanguage);
                    if (code.isBlank() || !rule.pattern().matcher(code).find()) {
                        continue;
                    }
                    int lineNumber = i + 1;
                    String dedupeKey = rule.key() + ":" + lineNumber;
                    if (seen.add(dedupeKey)) {
                        findings.add(toFinding(rule, normalizedLanguage, relativeFileName, lineNumber,
                                context(lines, i)));
                        perRuleCount.merge(rule.key(), 1, Integer::sum);
                    }
                }
            }
        }

        findings.sort(Comparator
                .comparingInt((Finding f) -> severityRank(f.severity()))
                .thenComparing(Finding::lineNumber)
                .thenComparing(Finding::ruleKey));
        return findings;
    }

    private Finding toFinding(SastRule rule, String language, String file, int line, String snippet) {
        return new Finding(rule.key(), rule.name(), rule.severity(), rule.category(), language, file,
                line, snippet, rule.description(), rule.risk(), rule.recommendation(), rule.cwe(), rule.owasp());
    }

    private static int severityRank(Enums.Severity severity) {
        return switch (severity) {
            case CRITICAL -> 0;
            case HIGH -> 1;
            case MEDIUM -> 2;
            case LOW -> 3;
            case INFO -> 4;
        };
    }

    private static int countLines(String text, int index) {
        int line = 1;
        for (int i = 0; i < index && i < text.length(); i++) {
            if (text.charAt(i) == '\n') {
                line++;
            }
        }
        return line;
    }

    private static String abbreviate(String text) {
        String value = text.replaceAll("\\s+", " ").trim();
        return value.length() > 500 ? value.substring(0, 500) + " ..." : value;
    }

    private static String context(String[] lines, int index) {
        StringBuilder sb = new StringBuilder();
        int from = Math.max(0, index - 2);
        int to = Math.min(lines.length - 1, index + 2);
        for (int i = from; i <= to; i++) {
            sb.append(String.format("%4d | %s%n", i + 1, lines[i]));
        }
        return sb.toString().stripTrailing();
    }

    /** Blanks comment text across the whole file while preserving offsets and line breaks. */
    private static String maskComments(String source, String language) {
        char[] chars = source.toCharArray();
        boolean slash = language.equals("java") || language.equals("javascript") || language.equals("php");
        boolean hash = language.equals("python") || language.equals("php") || language.equals("properties");
        boolean sqlComment = language.equals("sql");
        boolean block = slash || sqlComment;
        boolean html = language.equals("html");
        int i = 0;
        while (i < chars.length) {
            char c = chars[i];
            if (c == '\n' || c == '\r') {
                i++;
                continue;
            }
            int end = -1;
            if (slash && c == '/' && i + 1 < chars.length && chars[i + 1] == '/'
                    && (i == 0 || chars[i - 1] != ':')) {
                end = endOfLine(chars, i);
            } else if (hash && c == '#') {
                end = endOfLine(chars, i);
            } else if (sqlComment && c == '-' && i + 1 < chars.length && chars[i + 1] == '-') {
                end = endOfLine(chars, i);
            } else if (block && c == '/' && i + 1 < chars.length && chars[i + 1] == '*') {
                int close = indexOf(chars, "*/", i + 2);
                end = close < 0 ? chars.length : close + 2;
            } else if (html && i + 3 < chars.length && chars[i] == '<' && chars[i + 1] == '!'
                    && chars[i + 2] == '-' && chars[i + 3] == '-') {
                int close = indexOf(chars, "-->", i + 4);
                end = close < 0 ? chars.length : close + 3;
            }
            if (end < 0) {
                i++;
                continue;
            }
            for (int j = i; j < end && j < chars.length; j++) {
                if (chars[j] != '\n' && chars[j] != '\r') {
                    chars[j] = ' ';
                }
            }
            i = end;
        }
        return new String(chars);
    }

    private static int endOfLine(char[] chars, int from) {
        int i = from;
        while (i < chars.length && chars[i] != '\n' && chars[i] != '\r') {
            i++;
        }
        return i;
    }

    private static int indexOf(char[] chars, String token, int from) {
        outer:
        for (int i = from; i <= chars.length - token.length(); i++) {
            for (int j = 0; j < token.length(); j++) {
                if (chars[i + j] != token.charAt(j)) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    /** Blanks comment text while preserving line length and indentation. */
    private static String stripComment(String line, String language) {
        char[] chars = line.toCharArray();
        int start = -1;
        switch (language) {
            case "java", "javascript" -> start = marker(chars, "//");
            case "python" -> start = marker(chars, "#");
            case "php" -> {
                int slash = marker(chars, "//");
                int hash = marker(chars, "#");
                start = Math.min(slash >= 0 ? slash : Integer.MAX_VALUE, hash >= 0 ? hash : Integer.MAX_VALUE);
                if (start == Integer.MAX_VALUE) {
                    start = -1;
                }
            }
            case "sql" -> start = marker(chars, "--");
            case "html" -> {
                int idx = line.indexOf("<!--");
                if (idx >= 0) {
                    int end = line.indexOf("-->", idx);
                    start = idx;
                    Arrays.fill(chars, idx, end < 0 ? chars.length : Math.min(chars.length, end + 3), ' ');
                    return new String(chars);
                }
            }
            default -> {
                // Unknown languages are scanned as-is.
            }
        }
        if (start >= 0) {
            Arrays.fill(chars, start, chars.length, ' ');
        }
        return new String(chars);
    }

    private static int marker(char[] chars, String token) {
        for (int i = 0; i <= chars.length - token.length(); i++) {
            boolean matches = true;
            for (int j = 0; j < token.length(); j++) {
                if (chars[i + j] != token.charAt(j)) {
                    matches = false;
                    break;
                }
            }
            if (matches && !(i > 0 && chars[i - 1] == ':')) {
                return i;
            }
        }
        return -1;
    }

    private List<SastRule> buildRules() {
        List<SastRule> list = new ArrayList<>();

        list.add(SastRule.multiline("SQLI_STRING_CONCAT", "SQL Injection - string concatenation",
                Enums.Severity.CRITICAL, "Injection", SQL_LANGS,
                "(?:String\\s+\\w+\\s*=\\s*)?[\"'][^\"\\n]*\\b(?:SELECT|INSERT\\s+INTO|UPDATE|DELETE\\s+FROM)\\b[^\"\\n]*[\"']\\s*\\+\\s*[A-Za-z_$][\\w$.]*",
                "A SQL statement is assembled by concatenating a value that can originate from user input.",
                "An attacker can alter the query structure to read, modify or destroy data, or bypass authentication.",
                "Use parameterized queries / prepared statements and bind values separately from SQL text.",
                "CWE-89", "A03:2021 Injection"));

        list.add(SastRule.multiline("SQLI_BUILDER", "SQL Injection - dynamic query builder",
                Enums.Severity.HIGH, "Injection", Set.of("java"),
                "(?:StringBuilder|StringBuffer)[^;]{0,300}(?:SELECT|INSERT\\s+INTO|UPDATE|DELETE\\s+FROM)[^;]{0,300}\\.append\\s*\\(",
                "A SQL statement is built incrementally with a mutable string builder.",
                "Untrusted values appended to the query can change its meaning.",
                "Replace the builder with a parameterized PreparedStatement.",
                "CWE-89", "A03:2021 Injection"));

        list.add(SastRule.of("SQLI_TEMPLATE", "SQL Injection - template interpolation",
                Enums.Severity.CRITICAL, "Injection", Set.of("javascript", "python"),
                "(?:`[^\n`]*(?:SELECT|INSERT|UPDATE|DELETE)[^\n`]*\\$\\{[^}]+\\}`|f[\"'][^\n\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\n\"']*\\{[^}]+\\}[\"'])",
                "A SQL statement embeds a template expression directly in its text.",
                "Interpolated input can break out of the SQL literal and change the query.",
                "Use database-specific parameter placeholders and pass values separately.",
                "CWE-89", "A03:2021 Injection"));

        list.add(SastRule.of("SQLI_PHP_INTERPOLATION", "SQL Injection - PHP string interpolation",
                Enums.Severity.CRITICAL, "Injection", Set.of("php"),
                "\\$\\w+\\s*=\\s*[\"'][^\"\\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^\"\\n]*\\$[A-Za-z_]|[\"'][^\"\\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^\"\\n]*[\"']\\s*\\.\\s*\\$[A-Za-z_]",
                "A SQL statement interpolates or concatenates a PHP variable.",
                "Request-controlled variables can alter the query and expose data.",
                "Use PDO prepared statements with bound parameters.",
                "CWE-89", "A03:2021 Injection"));

        list.add(SastRule.of("SQLI_FORMAT", "SQL Injection - formatted query",
                Enums.Severity.HIGH, "Injection", SQL_LANGS,
                "(?:String\\.format|sprintf|format)\\s*\\([^;\\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^;\\n]*(?:%s|%d|\\{\\d\\})",
                "A SQL statement is assembled using a formatting function.",
                "Formatted values become executable SQL rather than bound data.",
                "Use prepared statements; never format untrusted values into SQL.",
                "CWE-89", "A03:2021 Injection"));

        list.add(SastRule.of("SQLI_DYNAMIC_SQL", "SQL Injection - dynamic SQL execution",
                Enums.Severity.CRITICAL, "Injection", Set.of("sql"),
                "(?:EXEC\\s*\\(\\s*['\"]?\\+|EXECUTE\\s+IMMEDIATE|sp_executesql\\s+[^;\\n]*\\+)",
                "Stored SQL is executed from a dynamically constructed string.",
                "Dynamic SQL can allow privilege escalation and data compromise.",
                "Use sp_executesql with parameters instead of string concatenation.",
                "CWE-89", "A03:2021 Injection"));

        list.add(SastRule.of("XSS_INNER_HTML", "Cross-Site Scripting - unsafe DOM sink",
                Enums.Severity.HIGH, "XSS", Set.of("javascript"),
                "\\.innerHTML\\s*=|document\\.write\\s*\\(|insertAdjacentHTML\\s*\\(|\\.outerHTML\\s*=",
                "Untrusted content is written into the DOM through an HTML-parsing sink.",
                "Script or event-handler markup can be injected and executed in the victim's browser.",
                "Use textContent for text, or sanitize with a vetted library such as DOMPurify before setting HTML.",
                "CWE-79", "A03:2021 Injection"));

        list.add(SastRule.of("XSS_PHP_ECHO", "Cross-Site Scripting - unescaped PHP output",
                Enums.Severity.HIGH, "XSS", Set.of("php"),
                "(?:echo|print)\\s+\\$_(?:GET|POST|REQUEST|COOKIE)\\s*\\[",
                "A request parameter is echoed directly into the response.",
                "Reflected script can execute in a user's browser and steal sessions or perform actions.",
                "Encode output with htmlspecialchars($value, ENT_QUOTES, 'UTF-8') or a template auto-escaper.",
                "CWE-79", "A03:2021 Injection"));

        list.add(SastRule.of("XSS_JSP", "Cross-Site Scripting - JSP expression",
                Enums.Severity.HIGH, "XSS", Set.of("java", "html"),
                "<%=\\s*request\\.getParameter|\\$\\{[^}]*param\\.",
                "A request parameter is written directly into a JSP/HTML response.",
                "Reflected script can execute in the browser.",
                "Use JSTL <c:out> or escape the value before rendering.",
                "CWE-79", "A03:2021 Injection"));

        list.add(SastRule.of("HARDCODED_PASSWORD", "Hardcoded password or secret",
                Enums.Severity.HIGH, "Secrets", WEB,
                "(?i)(?:password|passwd|pwd|secret|client_secret)\\s*[:=]\\s*[\"'][^\"']{4,}[\"']",
                "A password-like value is embedded directly in source code.",
                "Anyone with repository access obtains the credential; rotating it becomes difficult.",
                "Load secrets from environment variables or a secret manager and never commit them.",
                "CWE-798", "A07:2021 Identification and Authentication Failures"));

        list.add(SastRule.of("API_KEY_EXPOSURE", "Exposed API key or token",
                Enums.Severity.CRITICAL, "Secrets", WEB,
                "(?:AKIA|ASIA)[A-Z0-9]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|(?:api[_-]?key|apikey|access[_-]?token|secret[_-]?key)\\s*[:=]\\s*[\"'][A-Za-z0-9_\\-]{12,}[\"']",
                "A credential or provider-specific API key is present in source code.",
                "Leaked keys allow attackers to use paid services or access private data.",
                "Revoke the key immediately, then load it from a secret store or environment variable.",
                "CWE-798", "A07:2021 Identification and Authentication Failures"));

        list.add(SastRule.of("PRIVATE_KEY_COMMITTED", "Private key in source code",
                Enums.Severity.CRITICAL, "Secrets", WEB,
                "-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
                "A private key block is embedded in a source file.",
                "An attacker can impersonate the owner, decrypt traffic, or sign malicious artifacts.",
                "Remove the key, rotate it, and store it in a protected secret store.",
                "CWE-321", "A02:2021 Cryptographic Failures"));

        list.add(SastRule.of("WEAK_HASH", "Weak cryptographic hash (MD5/SHA-1)",
                Enums.Severity.HIGH, "Cryptography", WEB,
                "(?:MessageDigest\\.getInstance\\s*\\(\\s*[\"'](?:MD5|SHA-1|SHA1)[\"']|hashlib\\.(?:md5|sha1)\\s*\\(|\\b(?:md5|sha1)\\s*\\()",
                "A hash algorithm with known collision weaknesses is used.",
                "Collision attacks can forge signatures, certificates, or integrity checks.",
                "Use SHA-256 for integrity and a salted adaptive password hash (bcrypt/Argon2) for passwords.",
                "CWE-327", "A02:2021 Cryptographic Failures"));

        list.add(SastRule.of("WEAK_CIPHER", "Weak cipher mode or algorithm (DES/ECB)",
                Enums.Severity.HIGH, "Cryptography", WEB,
                "Cipher\\.getInstance\\s*\\(\\s*[\"'][^\"']*(?:DES|ECB|Blowfish)[^\"']*[\"']|des_cbc|DES\\s*\\(",
                "An obsolete cipher or deterministic ECB mode is configured.",
                "Attackers may recover plaintext or detect patterns in encrypted data.",
                "Use AES-256-GCM or AES-CBC with a random IV and authenticated encryption.",
                "CWE-327", "A02:2021 Cryptographic Failures"));

        list.add(SastRule.of("WEAK_PASSWORD_STORAGE", "Insecure password handling",
                Enums.Severity.HIGH, "Cryptography", WEB,
                "(?:md5|sha1|hashlib\\.md5)\\s*\\([^\\n)]*(?:password|passwd|pwd)|(?:password|passwd|pwd)[^;\\n]{0,60}(?:MD5|SHA1)",
                "A password appears to be hashed with a fast general-purpose digest or stored as plain text.",
                "Passwords can be recovered quickly using rainbow tables or GPU brute force.",
                "Use bcrypt, Argon2id, or PBKDF2 with a unique salt and appropriate work factor.",
                "CWE-916", "A02:2021 Cryptographic Failures"));

        list.add(SastRule.of("INSECURE_RANDOM", "Insecure random number generation",
                Enums.Severity.MEDIUM, "Cryptography", Set.of("java", "javascript", "python"),
                "new\\s+Random\\s*\\(|Math\\.random\\s*\\(|random\\.random\\s*\\(",
                "A non-cryptographic random generator is used in a security-relevant context.",
                "Predictable tokens, reset links, or session identifiers may be guessed.",
                "Use SecureRandom (Java), crypto.randomUUID() (JS), or secrets.token_urlsafe() (Python).",
                "CWE-338", "A02:2021 Cryptographic Failures"));

        list.add(SastRule.of("INSECURE_DESERIALIZATION", "Insecure deserialization",
                Enums.Severity.CRITICAL, "Deserialization", Set.of("java", "python", "php"),
                "new\\s+ObjectInputStream\\s*\\(|\\.readObject\\s*\\(|unserialize\\s*\\(|pickle\\.loads?\\s*\\(|yaml\\.load\\s*\\(|marshal\\.loads?\\s*\\(",
                "Untrusted data is deserialized into native objects.",
                "Deserialization gadgets can lead to remote code execution.",
                "Avoid native deserialization of untrusted data; use a restricted data format and validate schemas.",
                "CWE-502", "A08:2021 Software and Data Integrity Failures"));

        list.add(SastRule.of("MISSING_INPUT_VALIDATION", "Potential missing input validation",
                Enums.Severity.MEDIUM, "Input validation", WEB,
                "request\\.getParameter\\s*\\(|\\$_GET\\s*\\[|\\$_POST\\s*\\[|req\\.query\\s*\\[",
                "A request parameter is read; no validation is visible on this line.",
                "Unvalidated values may reach injection sinks or cause type/confusion errors.",
                "Validate against an allow-list, enforce length and type, and encode data at every output boundary.",
                "CWE-20", "A03:2021 Injection"));

        list.add(SastRule.of("INSECURE_FILE_HANDLING", "Path traversal / insecure file handling",
                Enums.Severity.HIGH, "File handling", WEB,
                "new\\s+File\\s*\\([^\\n)]*getParameter|Paths\\.get\\s*\\([^\\n)]*(?:getParameter|\\$_GET|req\\.query)|file_get_contents\\s*\\(\\s*\\$_(?:GET|POST|REQUEST)|Files\\.(?:readAllBytes|write|readString)\\s*\\([^\\n)]*getParameter",
                "A file path is derived from request data without visible normalization or allow-listing.",
                "An attacker may read or overwrite files outside the intended directory.",
                "Resolve the path against a fixed base directory, normalize it, and reject paths escaping that base.",
                "CWE-22", "A01:2021 Broken Access Control"));

        list.add(SastRule.of("COMMAND_INJECTION", "Dangerous command execution",
                Enums.Severity.CRITICAL, "Command injection", Set.of("java", "python", "php", "javascript"),
                "Runtime\\.getRuntime\\s*\\(\\)\\.exec|new\\s+ProcessBuilder\\s*\\(|os\\.system\\s*\\(|subprocess\\.(?:call|run|Popen|check_output)\\s*\\([^\\n)]*shell\\s*=\\s*True|shell_exec\\s*\\(|proc_open\\s*\\(|exec\\s*\\(\\s*\\$_(?:GET|POST|REQUEST)",
                "The application starts an external process or shell command.",
                "If any part of the command is user-controlled, arbitrary code execution is possible.",
                "Avoid shell invocation; use parameterized process APIs with an allow-list of fixed executables.",
                "CWE-78", "A03:2021 Injection"));

        list.add(SastRule.of("DYNAMIC_EVAL", "Dynamic code evaluation",
                Enums.Severity.CRITICAL, "Code injection", Set.of("javascript", "php", "python"),
                "(?:^|[^\\w.])eval\\s*\\(|new\\s+Function\\s*\\(|assert\\s*\\(\\s*[\"']|\\$\\{[^}]*(?:GET|POST|REQUEST)",
                "Code is evaluated from a string at runtime.",
                "Untrusted input can become executable code.",
                "Remove dynamic evaluation; parse data with a safe parser and use static logic.",
                "CWE-95", "A03:2021 Injection"));

        list.add(SastRule.of("DEBUG_MODE", "Debug or verbose error mode enabled",
                Enums.Severity.MEDIUM, "Misconfiguration", WEB,
                "spring\\.jpa\\.show-sql\\s*=\\s*true|DEBUG\\s*=\\s*True|APP_DEBUG\\s*=\\s*true|display_errors\\s*=\\s*['\"]?1|server\\.error\\.include-stacktrace\\s*=\\s*ALWAYS",
                "Debug output or verbose error details are enabled.",
                "Stack traces and SQL may be exposed to users and reveal internal structure.",
                "Disable debug mode in deployed environments and return generic error responses.",
                "CWE-489", "A05:2021 Security Misconfiguration"));

        list.add(SastRule.of("PERMISSIVE_CORS", "Permissive CORS policy",
                Enums.Severity.MEDIUM, "Misconfiguration", Set.of("java", "javascript", "python", "php"),
                "Access-Control-Allow-Origin\\s*['\"]?\\s*:\\s*['\"]?\\*|allowedOrigins\\s*\\(\\s*[\"']\\*[\"']|cors\\(\\).{0,40}permitAll",
                "Cross-origin requests are allowed from any origin.",
                "Malicious sites can read API responses using a victim's credentials.",
                "Allow only trusted origins and restrict methods/headers to what is required.",
                "CWE-942", "A05:2021 Security Misconfiguration"));

        list.add(SastRule.of("TLS_VERIFY_DISABLED", "TLS certificate verification disabled",
                Enums.Severity.HIGH, "Misconfiguration", WEB,
                "verify\\s*=\\s*False|CURLOPT_SSL_VERIFYPEER\\s*,\\s*false|trustAllCerts|TRUST_ALL_CERTIFICATES",
                "Certificate validation is explicitly disabled for an outbound connection.",
                "An attacker can intercept traffic with a man-in-the-middle attack.",
                "Keep certificate verification enabled and install the correct CA certificate.",
                "CWE-295", "A02:2021 Cryptographic Failures"));

        list.add(SastRule.of("SQL_HARDCODED_DB_PASSWORD", "Hardcoded database credential in SQL script",
                Enums.Severity.HIGH, "Secrets", Set.of("sql"),
                "CREATE\\s+USER[^;\\n]{0,120}IDENTIFIED\\s+BY\\s*['\"][^'\"]+['\"]|CREATE\\s+LOGIN[^;\\n]{0,120}PASSWORD\\s*=\\s*['\"]",
                "A database script sets a literal password for an account.",
                "Deployed credentials become visible in source control and logs.",
                "Inject credentials through deployment parameters or a secret manager.",
                "CWE-798", "A07:2021 Identification and Authentication Failures"));

        list.add(SastRule.of("HTML_INLINE_SCRIPT", "Inline script with dynamic content",
                Enums.Severity.LOW, "XSS", Set.of("html"),
                "<script[^>]*>[^<]{0,200}(?:\\$\\{|\\{\\{|<%=|document\\.write)",
                "An inline script contains a server-side or template expression.",
                "If the expression contains untrusted data, reflected XSS is possible.",
                "Move logic to an external script and pass data as JSON encoded with a trusted encoder.",
                "CWE-79", "A03:2021 Injection"));

        return list;
    }
}
