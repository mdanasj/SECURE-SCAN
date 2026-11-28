package com.securescan.securescan.remediation;

import com.securescan.securescan.model.Vulnerability;
import org.springframework.stereotype.Component;

import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Rule-based remediation engine. Every suggestion is deterministic and explainable.
 * When no safe automatic rewrite is known, the engine returns the original text
 * plus explicit manual guidance instead of inventing a patch.
 */
@Component
public class RemediationEngine {

    public record Result(String correctedCode, String explanation, String improvement, boolean autoPatched) {
    }

    public Result generate(Vulnerability vulnerability, String originalCode) {
        String source = originalCode == null ? "" : originalCode;
        String ruleKey = vulnerability.getRuleKey() == null ? "" : vulnerability.getRuleKey();
        String language = vulnerability.getLanguage() == null ? "" : vulnerability.getLanguage();
        int[] changes = {0};

        String corrected = switch (ruleKey) {
            case "SQLI_STRING_CONCAT" -> fixSqlConcat(source, language, changes);
            case "SQLI_BUILDER" -> fixSqlBuilder(source, changes);
            case "SQLI_TEMPLATE" -> fixSqlTemplate(source, language, changes);
            case "SQLI_PHP_INTERPOLATION" -> fixPhpSql(source, changes);
            case "SQLI_FORMAT" -> fixSqlFormat(source, language, changes);
            case "SQLI_DYNAMIC_SQL" -> replace(source,
                    Pattern.compile("EXEC\\s*\\(\\s*['\"]?\\s*\\+?[^;\\n]*", Pattern.CASE_INSENSITIVE),
                    m -> "EXEC sp_executesql @statement, N'@value nvarchar(256)', @value = @userValue;", changes);
            case "XSS_INNER_HTML" -> replace(source,
                    Pattern.compile("\\.innerHTML\\s*="),
                    m -> ".textContent =", changes);
            case "XSS_PHP_ECHO" -> replace(source,
                    Pattern.compile("(echo|print)\\s+(\\$_(?:GET|POST|REQUEST|COOKIE)\\s*\\[[^\\]]+\\])"),
                    m -> m.group(1) + " htmlspecialchars(" + m.group(2) + " ?? '', ENT_QUOTES, 'UTF-8')", changes);
            case "XSS_JSP" -> replace(source,
                    Pattern.compile("<%=\\s*request\\.getParameter\\s*\\(\\s*[\"'][^\"']+[\"']\\s*\\)\\s*%>"),
                    m -> "<c:out value=\"${param.name}\" />", changes);
            case "HARDCODED_PASSWORD", "API_KEY_EXPOSURE" -> replaceSecrets(source, language, changes);
            case "PRIVATE_KEY_COMMITTED" -> replace(source,
                    Pattern.compile("-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\\s\\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
                    m -> envExpression(language, "APP_PRIVATE_KEY") + " // Load from a protected secret store", changes);
            case "WEAK_HASH" -> fixWeakHash(source, language, changes);
            case "WEAK_CIPHER" -> replace(source,
                    Pattern.compile("Cipher\\.getInstance\\s*\\(\\s*[\"'][^\"']*[\"']"),
                    m -> "Cipher.getInstance(\"AES/GCM/NoPadding\"", changes);
            case "WEAK_PASSWORD_STORAGE" -> fixPasswordStorage(source, language, changes);
            case "INSECURE_RANDOM" -> fixRandom(source, language, changes);
            case "INSECURE_DESERIALIZATION" -> replace(source,
                    Pattern.compile("(?:new\\s+ObjectInputStream\\s*\\([^;\\n]*\\)\\.readObject\\s*\\(\\s*\\)|\\.readObject\\s*\\(\\s*\\)|unserialize\\s*\\([^;\\n]*\\)|pickle\\.loads?\\s*\\([^;\\n]*\\)|yaml\\.load\\s*\\([^;\\n]*\\))"),
                    m -> "parseValidatedJson(input) // Safe, schema-validated data format", changes);
            case "MISSING_INPUT_VALIDATION" -> replace(source,
                    Pattern.compile("(request\\.getParameter\\s*\\([^)\\n]*\\)|\\$_GET\\s*\\[[^\\]\\n]+\\]|\\$_POST\\s*\\[[^\\]\\n]+\\]|req\\.query\\s*\\[[^\\]\\n]+\\])"),
                    m -> "validateInput(" + m.group(1) + ")", changes);
            case "INSECURE_FILE_HANDLING" -> replace(source,
                    Pattern.compile("(?:new\\s+File\\s*\\([^;\\n]*getParameter\\s*\\([^)\\n]*\\)\\s*\\)|Paths\\.get\\s*\\([^;\\n]*getParameter\\s*\\([^)\\n]*\\)\\s*\\)|file_get_contents\\s*\\(\\s*\\$_(?:GET|POST|REQUEST)\\s*\\[[^\\]\\n]+\\]\\s*\\))"),
                    m -> "resolveWithinAllowedDirectory(baseDirectory, userSuppliedPath)", changes);
            case "COMMAND_INJECTION" -> fixCommandExecution(source, language, changes);
            case "DYNAMIC_EVAL" -> replace(source,
                    Pattern.compile("(eval|new Function)\\s*\\(([^;\\n]*)"),
                    m -> "parseTrustedData(" + m.group(2), changes);
            case "DEBUG_MODE" -> fixDebugMode(source, changes);
            case "PERMISSIVE_CORS" -> replace(source,
                    Pattern.compile("(Access-Control-Allow-Origin\\s*['\"]?\\s*:\\s*['\"]?)\\*|(allowedOrigins\\s*\\(\\s*[\"'])\\*([\"'])"),
                    m -> m.group(1) != null
                            ? m.group(1) + "https://app.example.com'"
                            : m.group(2) + "https://app.example.com" + m.group(3), changes);
            case "TLS_VERIFY_DISABLED" -> replace(source,
                    Pattern.compile("(verify\\s*=\\s*)False|(CURLOPT_SSL_VERIFYPEER\\s*,\\s*)false|(TRUST_ALL_CERTIFICATES)"),
                    m -> m.group(1) != null ? m.group(1) + "True"
                            : m.group(2) != null ? m.group(2) + "true" : "STRICT_CERTIFICATE_VALIDATION", changes);
            case "SQL_HARDCODED_DB_PASSWORD" -> replace(source,
                    Pattern.compile("(IDENTIFIED\\s+BY|PASSWORD\\s*=)\\s*['\"][^'\"]+['\"]", Pattern.CASE_INSENSITIVE),
                    m -> m.group(1) + " '${DB_PASSWORD}' /* injected at deployment */", changes);
            case "HTML_INLINE_SCRIPT" -> replace(source,
                    Pattern.compile("(\\$\\{[^}]+\\}|\\{\\{[^}]+\\}\\}|<%=\\s*[^%]+%>)"),
                    m -> "/* escapeJs(" + m.group(1) + ") */", changes);
            default -> source;
        };

        boolean patched = changes[0] > 0;
        String explanation = explanationFor(ruleKey, patched, changes[0], vulnerability.getRecommendation());
        String improvement = vulnerability.getRisk() == null
                ? "Reduces exposure to " + vulnerability.getCategory() + "."
                : vulnerability.getRisk();
        if (!patched) {
            corrected = guidanceHeader(vulnerability) + source;
        }
        return new Result(corrected, explanation, improvement, patched);
    }

    private static String fixSqlConcat(String source, String language, int[] changes) {
        if ("php".equals(language)) {
            return replace(source,
                    Pattern.compile("(?:\\$\\w+\\s*=\\s*)?[\"'][^\"\\n]*\\b(?:SELECT|INSERT\\s+INTO|UPDATE|DELETE\\s+FROM)\\b[^\"\\n]*[\"']\\s*\\+\\s*[A-Za-z_$][\\w$.]*;?", Pattern.CASE_INSENSITIVE),
                    m -> "SELECT ... WHERE column = ?  // bind user value with PDO: $stmt->execute([$userInput]);",
                    changes);
        }
        if ("python".equals(language)) {
            return replace(source,
                    Pattern.compile("(?:\\w+\\s*=\\s*)?[\"'][^\"']*\\b(?:SELECT|INSERT\\s+INTO|UPDATE|DELETE\\s+FROM)\\b[^\"']*[\"']\\s*\\+\\s*[A-Za-z_$][\\w$.]*",
                            Pattern.CASE_INSENSITIVE),
                    m -> "\"SELECT ... WHERE column = %s\"  # cursor.execute(sql, (user_input,))",
                    changes);
        }
        if ("javascript".equals(language)) {
            return replace(source,
                    Pattern.compile("[\"'][^\"']*\\b(?:SELECT|INSERT\\s+INTO|UPDATE|DELETE\\s+FROM)\\b[^\"']*[\"']\\s*\\+\\s*[A-Za-z_$][\\w$.]*",
                            Pattern.CASE_INSENSITIVE),
                    m -> "\"SELECT ... WHERE column = ?\", [userInput]",
                    changes);
        }
        return replace(source,
                Pattern.compile("(?:String\\s+)?[\\w.]*\\s*=?\\s*[\"'][^\"\\n]*\\b(?:SELECT|INSERT\\s+INTO|UPDATE|DELETE\\s+FROM)\\b[^\"\\n]*[\"']\\s*\\+\\s*[A-Za-z_$][\\w$.]*\\s*(?:\\+\\s*[\"'][^\"\\n]*[\"'])?\\s*;",
                        Pattern.CASE_INSENSITIVE),
                m -> "String sql = \"SELECT ... WHERE column = ?\";\n"
                        + "try (PreparedStatement statement = connection.prepareStatement(sql)) {\n"
                        + "    statement.setString(1, userInput);\n"
                        + "    // execute the statement here\n"
                        + "}", changes);
    }

    private static String fixSqlBuilder(String source, int[] changes) {
        return replace(source,
                Pattern.compile("(?:StringBuilder|StringBuffer)\\s+\\w+\\s*=\\s*new\\s+(?:StringBuilder|StringBuffer)\\s*\\([^;]*\\);(?:[^;]{0,400}\\.append\\s*\\([^;]*\\);)+", Pattern.CASE_INSENSITIVE),
                m -> "String sql = \"SELECT ... WHERE column = ?\";\n"
                        + "try (PreparedStatement statement = connection.prepareStatement(sql)) {\n"
                        + "    statement.setString(1, userInput);\n"
                        + "}", changes);
    }

    private static String fixSqlTemplate(String source, String language, int[] changes) {
        String replacement = "python".equals(language)
                ? "\"SELECT ... WHERE column = %s\"  # cursor.execute(sql, (user_input,))"
                : "\"SELECT ... WHERE column = ?\", [userInput]  // db.query(sql, values)";
        return replace(source,
                Pattern.compile("(?:`[^\\n`]*(?:SELECT|INSERT|UPDATE|DELETE)[^\\n`]*\\$\\{[^}]+\\}`|f[\"'][^\n\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\n\"']*\\{[^}]+\\}[\"'])", Pattern.CASE_INSENSITIVE),
                m -> replacement, changes);
    }

    private static String fixPhpSql(String source, int[] changes) {
        return replace(source,
                Pattern.compile("\\$\\w+\\s*=\\s*[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*[\"'];?", Pattern.CASE_INSENSITIVE),
                m -> "$sql = \"SELECT ... WHERE column = ?\";\n"
                        + "$stmt = $pdo->prepare($sql);\n"
                        + "$stmt->execute([$userInput]);", changes);
    }

    private static String fixSqlFormat(String source, String language, int[] changes) {
        String replacement = switch (language) {
            case "python" -> "cursor.execute(\"SELECT ... WHERE column = %s\", (user_input,))";
            case "php" -> "$stmt = $pdo->prepare(\"SELECT ... WHERE column = ?\"); $stmt->execute([$userInput]);";
            case "javascript" -> "db.query(\"SELECT ... WHERE column = ?\", [userInput])";
            default -> "connection.prepareStatement(\"SELECT ... WHERE column = ?\") // bind with setString(1, userInput)";
        };
        return replace(source,
                Pattern.compile("(?:String\\.format|sprintf|format)\\s*\\([^;\\n]*(?:SELECT|INSERT|UPDATE|DELETE)[^;\\n]*\\)", Pattern.CASE_INSENSITIVE),
                m -> replacement, changes);
    }

    private static String replaceSecrets(String source, String language, int[] changes) {
        String env = envExpression(language, "APP_SECRET");
        String patched = replace(source,
                Pattern.compile("((?:password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|access[_-]?token|secret[_-]?key)\\s*[:=]\\s*)([\"'])[^\"']{4,}\\2", Pattern.CASE_INSENSITIVE),
                m -> m.group(1) + m.group(2) + env + m.group(2), changes);
        if (changes[0] > 0) {
            return patched;
        }
        return replace(source,
                Pattern.compile("(?:AKIA|ASIA)[A-Z0-9]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}"),
                m -> env, changes);
    }

    private static String envExpression(String language, String name) {
        return switch (language) {
            case "python" -> "os.environ.get('" + name + "')";
            case "javascript" -> "process.env." + name;
            case "php" -> "getenv('" + name + "')";
            default -> "System.getenv(\"" + name + "\")";
        };
    }

    private static String fixWeakHash(String source, String language, int[] changes) {
        String patched = replace(source,
                Pattern.compile("MessageDigest\\.getInstance\\s*\\(\\s*[\"'](?:MD5|SHA-1|SHA1)[\"']\\s*\\)"),
                m -> "MessageDigest.getInstance(\"SHA-256\")", changes);
        patched = replace(patched,
                Pattern.compile("hashlib\\.(?:md5|sha1)\\s*\\("),
                m -> "hashlib.sha256(", changes);
        return replace(patched,
                Pattern.compile("(?<![\\w.])(?:md5|sha1)\\s*\\("),
                m -> "sha256(", changes);
    }

    private static String fixPasswordStorage(String source, String language, int[] changes) {
        String replacement = switch (language) {
            case "python" -> "bcrypt.hashpw(password.encode(), bcrypt.gensalt())";
            case "php" -> "password_hash($password, PASSWORD_BCRYPT)";
            case "javascript" -> "await bcrypt.hash(password, 12)";
            default -> "new BCryptPasswordEncoder().encode(password)";
        };
        return replace(source,
                Pattern.compile("(?:md5|sha1|hashlib\\.md5)\\s*\\([^\\n)]*(?:password|passwd|pwd)[^\\n)]*\\)|(?:password|passwd|pwd)\\s*[:=]\\s*[\"'][^\"']*[\"']", Pattern.CASE_INSENSITIVE),
                m -> replacement, changes);
    }

    private static String fixRandom(String source, String language, int[] changes) {
        String patched = replace(source, Pattern.compile("new\\s+Random\\s*\\(\\)"),
                m -> "new SecureRandom()", changes);
        patched = replace(patched, Pattern.compile("Math\\.random\\s*\\(\\)"),
                m -> "SecureRandom.getInstanceStrong().nextDouble()", changes);
        return replace(patched, Pattern.compile("random\\.random\\s*\\(\\)"),
                m -> "secrets.randbelow(1_000_000)", changes);
    }

    private static String fixCommandExecution(String source, String language, int[] changes) {
        String replacement = switch (language) {
            case "python" -> "subprocess.run([ALLOWED_EXECUTABLE, validated_argument], shell=False, check=True)";
            case "php" -> "proc_open([ALLOWED_EXECUTABLE, $validatedArgument], $descriptors, $pipes)";
            case "javascript" -> "spawn(ALLOWED_EXECUTABLE, [validatedArgument], { shell: false })";
            default -> "new ProcessBuilder(ALLOWED_EXECUTABLE, validatedArgument)";
        };
        return replace(source,
                Pattern.compile("(?:Runtime\\.getRuntime\\s*\\(\\)\\.exec\\s*\\([^;\\n]*\\)|new\\s+ProcessBuilder\\s*\\([^;\\n]*\\)|os\\.system\\s*\\([^;\\n]*\\)|subprocess\\.(?:call|run|Popen|check_output)\\s*\\([^;\\n]*\\)|shell_exec\\s*\\([^;\\n]*\\))"),
                m -> replacement, changes);
    }

    private static String fixDebugMode(String source, int[] changes) {
        String patched = replace(source, Pattern.compile("(?i)(spring\\.jpa\\.show-sql\\s*=\\s*)true"),
                m -> m.group(1) + "false", changes);
        patched = replace(patched, Pattern.compile("(?i)(DEBUG\\s*=\\s*)True"),
                m -> m.group(1) + "False", changes);
        patched = replace(patched, Pattern.compile("(?i)(APP_DEBUG\\s*=\\s*)true"),
                m -> m.group(1) + "false", changes);
        return replace(patched, Pattern.compile("(?i)(display_errors\\s*=\\s*)['\"]?1['\"]?"),
                m -> m.group(1) + "0", changes);
    }

    private static String replace(String source, Pattern pattern, Function<Matcher, String> replacement, int[] changes) {
        Matcher matcher = pattern.matcher(source);
        StringBuffer sb = new StringBuffer();
        while (matcher.find()) {
            matcher.appendReplacement(sb, Matcher.quoteReplacement(replacement.apply(matcher)));
            changes[0]++;
        }
        matcher.appendTail(sb);
        return sb.toString();
    }

    private static String guidanceHeader(Vulnerability vulnerability) {
        return "/*\n * SecureScan remediation guidance (" + vulnerability.getName() + ")\n"
                + " * No safe automatic rewrite is available for this pattern yet.\n"
                + " * Manual fix: " + nullToEmpty(vulnerability.getRecommendation()) + "\n"
                + " * Original source preserved below for review.\n */\n";
    }

    private static String explanationFor(String ruleKey, boolean patched, int count, String recommendation) {
        String base = patched
                ? "The rule-based remediation engine applied " + count
                + " deterministic transformation(s) to the original source: "
                : "No automatic source transformation was applied. ";
        return base + nullToEmpty(recommendation)
                + " Review every changed line before deploying; this engine does not perform full semantic analysis.";
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
