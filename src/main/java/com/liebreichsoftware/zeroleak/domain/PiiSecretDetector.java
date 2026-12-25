package com.liebreichsoftware.zeroleak.domain;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic 18-rule EU PII &amp; Cloud/API Secret detector for ZeroLeak JetBrains Guard.
 * <p>
 * 100% local JVM execution — zero network calls, zero third-party dependencies,
 * zero plaintext PII/secrets persisted or exported.
 */
public final class PiiSecretDetector {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();
    private static final String RUNTIME_GUARD_SALT = "zeroleak-jetbrains-runtime-plaintext-guard";

    private static final Pattern LOWER_RE = Pattern.compile("[a-z]");
    private static final Pattern UPPER_RE = Pattern.compile("[A-Z]");
    private static final Pattern DIGIT_RE = Pattern.compile("[0-9]");
    private static final Pattern SYMBOL_RE = Pattern.compile("[^a-zA-Z0-9]");

    private static final Pattern ANTI_CARD_CONTEXT_RE = Pattern.compile(
            "(?:tel(?:efon|ephone)?|phone|fax|mobil(?:e)?|call|whatsapp|order|invoice|rechnung|ticket|tracking|shipment|sku|ean|isbn|uuid|guid|timestamp|commit|sha|version)(?:[_\\s-]?(?:id|no|num|number|nr|ref))?\\s*[:=#-]?\\s*$",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern TRAILING_PLUS_RE = Pattern.compile("\\+\\s*$");

    private static final Pattern PHONE_LABEL_CONTEXT_RE = Pattern.compile(
            "(?:tel(?:efon|ephone)?|phone|mobil(?:e)?|handy|fax|rufnummer|hotline|call|fon)\\s*[:=]\\s*$",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern STEUER_ID_CONTEXT_RE = Pattern.compile(
            "(?:steuer[\\s-]*id(?:nr)?|identifikationsnummer|tax[\\s-]*id|tin|idnr)\\s*[:=#-]?\\s*$",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern SSN_CONTEXT_RE = Pattern.compile(
            "(?:ssn|social\\s*security(?:\\s*number)?)\\s*[:=#-]?\\s*$",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern PASSPORT_CONTEXT_RE = Pattern.compile(
            "(?:passport(?:\\s*(?:no|num|number|id))?|reisepass(?:\\s*(?:nr|nummer))?|pass(?:nr|nummer)|passeport(?:\\s*n[o\\u00B0])?|pasaporte)\\s*[:=#-]?\\s*$",
            Pattern.CASE_INSENSITIVE
    );

    private static final Set<String> DEFAULT_IGNORED_EMAIL_DOMAINS = Set.of(
            "example.com",
            "example.org",
            "example.net",
            "test.com",
            "localhost",
            "invalid"
    );

    private static final List<String> IGNORED_EMAIL_LOCAL_PREFIXES = List.of(
            "noreply",
            "no-reply",
            "donotreply",
            "do-not-reply",
            "mailer-daemon"
    );

    // Compiled rule patterns
    private static final Pattern PEM_BLOCK_RE = Pattern.compile(
            "-----BEGIN ((?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY)-----[\\s\\S]*?-----END \\1-----"
    );
    private static final Pattern PEM_LINE_RE = Pattern.compile(
            "-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY-----"
    );
    private static final Pattern PEM_TYPE_RE = Pattern.compile(
            "^-----BEGIN ([A-Z0-9 ]+?)PRIVATE KEY-----"
    );
    private static final Pattern AWS_ACCESS_RE = Pattern.compile(
            "\\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\\b"
    );
    private static final Pattern AWS_SECRET_RE = Pattern.compile(
            "(?:aws[_-]?secret(?:[_-]?access)?[_-]?key|secretAccessKey)\\s*[:=]\\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern STRIPE_LIVE_RE = Pattern.compile(
            "\\b((?:sk|rk)_live_[A-Za-z0-9]{24,99})\\b"
    );
    private static final Pattern GITHUB_TOKEN_RE = Pattern.compile(
            "\\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\\b"
    );
    private static final Pattern OPENAI_KEY_RE = Pattern.compile(
            "\\b(sk-(?:proj|svcacct)-[A-Za-z0-9_-]{24,180}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\\b"
    );
    private static final Pattern SLACK_TOKEN_RE = Pattern.compile(
            "\\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}(?:-[A-Za-z0-9]{24,34})?|xapp-1-[A-Z0-9]{8,}-[0-9]{10,}-[A-Za-z0-9]{32,})\\b"
    );
    private static final Pattern GCP_API_KEY_RE = Pattern.compile(
            "\\b(AIza[0-9A-Za-z_-]{35})\\b"
    );
    private static final Pattern DB_URI_RE = Pattern.compile(
            "\\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|rediss?|amqps?|mssql)://[^:\\s/@\"'<>]+:([^@\\s/\"'<>]{6,})@[^\\s\"'<>]+)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern DB_URI_MASK_RE = Pattern.compile(
            "^([a-zA-Z0-9+.-]+://)([^:\\s/@]+):([^@\\s/]+)@"
    );
    private static final Pattern JWT_RE = Pattern.compile(
            "\\b(eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{16,})\\b"
    );
    private static final Pattern HIGH_ENTROPY_BEARER_RE = Pattern.compile(
            "(?:Authorization\\s*:\\s*Bearer\\s+|(?:api[_-]?key|access[_-]?token|client[_-]?secret|bearer[_-]?token|private[_-]?token|auth[_-]?token)\\s*[:=]\\s*[\"']?)([A-Za-z0-9._~+/=!#$%^&*-]{20,128})(?:[\"']|\\b)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern IBAN_CANDIDATE_RE = Pattern.compile(
            "\\b([A-Z]{2}[0-9]{2}(?:[ -]?[A-Z0-9]{2,4}){3,8})\\b"
    );
    private static final Pattern CREDIT_CARD_RE = Pattern.compile(
            "(?<![+\\dA-Za-z])([3456][0-9]{3}(?:[ -]?[0-9]{4}){2,3}(?:[ -]?[0-9]{1,4})?)(?![\\dA-Za-z])"
    );
    private static final Pattern STEUER_ID_RE = Pattern.compile(
            "(?<!\\d)([1-9][0-9]{10}|[1-9][0-9]{1}\\s[0-9]{3}\\s[0-9]{3}\\s[0-9]{3})(?!\\d)"
    );
    private static final Pattern SSN_DASHED_RE = Pattern.compile(
            "(?<![\\d-])([0-9]{3}-[0-9]{2}-[0-9]{4})(?![\\d-])"
    );
    private static final Pattern SSN_PLAIN_RE = Pattern.compile(
            "(?<!\\d)([0-9]{9})(?!\\d)"
    );
    private static final Pattern EU_PASSPORT_RE = Pattern.compile(
            "\\b([A-Z0-9]{8,9})\\b"
    );
    private static final Pattern EMAIL_RE = Pattern.compile(
            "\\b([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{2,253}\\.[A-Za-z]{2,12})\\b"
    );
    private static final Pattern PHONE_INTL_RE = Pattern.compile(
            "(?<![\\dA-Za-z])(\\+(?:49|43|41|44|33|31|39|34|1)[\\s.-]?(?:\\(0\\)[\\s.-]?)?(?:\\([0-9]{2,5}\\)|[0-9]{2,5})(?:[\\s.-]?[0-9]{2,5}){2,3})(?![\\dA-Za-z])"
    );
    private static final Pattern PHONE_LOCAL_RE = Pattern.compile(
            "(?<![+\\d])((?:0[1-9][0-9]{1,4}|\\([0-9]{3}\\))[\\s/-]?[0-9]{3,5}[\\s/-]?[0-9]{3,5})(?!\\d)"
    );
    private static final Pattern NON_DIGITS_RE = Pattern.compile("\\D+");
    private static final Pattern WS_OR_DASH_RE = Pattern.compile("[\\s-]+");
    private static final Pattern WHITESPACE_RE = Pattern.compile("\\s+");

    private PiiSecretDetector() {
    }

    public static final class PlaintextPersistenceBlockedException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public PlaintextPersistenceBlockedException(String message) {
            super(message);
        }
    }

    private record LineCandidate(
            RuleId ruleId,
            int start,
            int end,
            String rawValue,
            String normalizedValue
    ) {
        int priority() {
            return ruleId.priority();
        }
    }

    private record MaskedSpan(int start, int end, String masked) {
    }

    public static boolean hasMultiClassEntropy(String value) {
        int classes = 0;
        if (LOWER_RE.matcher(value).find()) classes++;
        if (UPPER_RE.matcher(value).find()) classes++;
        if (DIGIT_RE.matcher(value).find()) classes++;
        if (SYMBOL_RE.matcher(value).find()) classes++;
        return classes >= 3;
    }

    /**
     * Generates a cryptographically strong 256-bit random hex salt for per-project HMAC fingerprinting.
     */
    public static String generateProjectSalt() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        return HEX.formatHex(bytes);
    }

    /**
     * Computes a deterministic, per-project salted HMAC-SHA256 fingerprint (32 lowercase hex chars / 128 bits).
     * Never stores or leaks plaintext PII/secrets.
     */
    public static String computeFindingHash(RuleId ruleId, String normalizedValue, String projectSalt) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            SecretKeySpec keySpec = new SecretKeySpec(projectSalt.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
            mac.init(keySpec);
            byte[] digest = mac.doFinal((ruleId.name() + "|" + normalizedValue).getBytes(StandardCharsets.UTF_8));
            return HEX.formatHex(digest).substring(0, 32);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 algorithm unavailable in JVM", e);
        }
    }

    private static String maskGenericEdges(String value, int keepStart, int keepEnd) {
        String trimmed = value.trim();
        if (trimmed.length() <= keepStart + keepEnd + 2) {
            if (trimmed.length() <= 4) {
                return "••••";
            }
            return "••••" + trimmed.substring(trimmed.length() - 2);
        }
        int maskedLen = Math.min(12, Math.max(4, trimmed.length() - keepStart - keepEnd));
        return trimmed.substring(0, keepStart)
                + "•".repeat(maskedLen)
                + trimmed.substring(trimmed.length() - keepEnd);
    }

    /**
     * Produces a strictly masked preview safe for UI, Tool Windows, logs, and GDPR CSV exports.
     * Example IBAN: {@code DE89••••••••••••0130}
     */
    public static String maskSensitiveValue(RuleId ruleId, String rawValue) {
        String trimmed = rawValue.trim();
        return switch (ruleId) {
            case PII_IBAN -> {
                String clean = WS_OR_DASH_RE.matcher(trimmed).replaceAll("").toUpperCase(Locale.ROOT);
                if (clean.length() < 10) yield "••••••••";
                yield clean.substring(0, 4) + "••••••••••••" + clean.substring(clean.length() - 4);
            }
            case PII_CREDIT_CARD -> {
                String digits = WS_OR_DASH_RE.matcher(trimmed).replaceAll("");
                if (digits.length() < 12) yield "••••••••";
                yield digits.substring(0, 4) + "-••••-••••-" + digits.substring(digits.length() - 4);
            }
            case PII_DE_STEUER_ID -> {
                String digits = WS_OR_DASH_RE.matcher(trimmed).replaceAll("");
                yield "•••••••" + digits.substring(Math.max(0, digits.length() - 4));
            }
            case PII_US_SSN -> {
                String digits = WS_OR_DASH_RE.matcher(trimmed).replaceAll("");
                yield "•••-••-" + digits.substring(Math.max(0, digits.length() - 4));
            }
            case PII_EU_PASSPORT -> {
                String clean = WS_OR_DASH_RE.matcher(trimmed).replaceAll("").toUpperCase(Locale.ROOT);
                if (clean.length() < 4) yield "••••••••";
                yield clean.substring(0, 2) + "•••••" + clean.substring(clean.length() - 2);
            }
            case PII_EMAIL -> {
                int atIdx = trimmed.indexOf('@');
                if (atIdx <= 0) yield "•••@•••";
                String domain = trimmed.substring(atIdx + 1);
                yield trimmed.charAt(0) + "•••@" + domain;
            }
            case PII_PHONE -> {
                String digits = NON_DIGITS_RE.matcher(trimmed).replaceAll("");
                String tail = digits.length() >= 2 ? digits.substring(digits.length() - 2) : digits;
                String prefix = trimmed.startsWith("+") && trimmed.length() >= 3 ? trimmed.substring(0, 3) : "";
                yield (prefix.isEmpty() ? "" : prefix + " ") + "••• ••• ••" + tail;
            }
            case SECRET_PRIVATE_KEY -> {
                Matcher tm = PEM_TYPE_RE.matcher(trimmed);
                if (tm.find()) {
                    String keyType = tm.group(1).trim();
                    if (!keyType.isEmpty()) {
                        yield "PEM " + keyType + " PRIVATE KEY •••••••••••• [REDACTED]";
                    }
                }
                yield "PEM PRIVATE KEY •••••••••••• [REDACTED]";
            }
            case SECRET_AWS_ACCESS_KEY -> maskGenericEdges(trimmed, 4, 4);
            case SECRET_STRIPE_LIVE_KEY ->
                    trimmed.substring(0, Math.min(8, trimmed.length()))
                            + "••••••••••••"
                            + trimmed.substring(Math.max(0, trimmed.length() - 4));
            case SECRET_GITHUB_TOKEN -> {
                int prefixEnd = trimmed.startsWith("github_pat_") ? 11 : 4;
                yield trimmed.substring(0, Math.min(prefixEnd, trimmed.length()))
                        + "••••••••••••"
                        + trimmed.substring(Math.max(0, trimmed.length() - 4));
            }
            case SECRET_OPENAI_KEY -> {
                int prefixEnd = trimmed.startsWith("sk-proj-") ? 8 : (trimmed.startsWith("sk-svcacct-") ? 11 : 3);
                yield trimmed.substring(0, Math.min(prefixEnd, trimmed.length()))
                        + "••••••••••••"
                        + trimmed.substring(Math.max(0, trimmed.length() - 4));
            }
            case SECRET_SLACK_TOKEN ->
                    trimmed.substring(0, Math.min(5, trimmed.length()))
                            + "••••-••••-••••"
                            + trimmed.substring(Math.max(0, trimmed.length() - 4));
            case SECRET_GCP_API_KEY ->
                    trimmed.substring(0, Math.min(4, trimmed.length()))
                            + "••••••••••••"
                            + trimmed.substring(Math.max(0, trimmed.length() - 4));
            case SECRET_DB_CONNECTION_URI ->
                    DB_URI_MASK_RE.matcher(trimmed).replaceFirst("$1$2:••••••••@");
            case SECRET_JWT ->
                    "eyJ••••.eyJ••••.••••" + trimmed.substring(Math.max(0, trimmed.length() - 4));
            case SECRET_AWS_SECRET_KEY, SECRET_HIGH_ENTROPY_BEARER ->
                    maskGenericEdges(trimmed, 0, 4);
        };
    }

    private static String buildRedactedContextPreview(
            String line,
            List<MaskedSpan> allLineSpans,
            int targetIdx
    ) {
        if (allLineSpans.isEmpty() || targetIdx < 0 || targetIdx >= allLineSpans.size()) {
            return "";
        }
        record IndexedSpan(int start, int end, String masked, int origIdx) {
        }

        List<IndexedSpan> indexed = new ArrayList<>(allLineSpans.size());
        for (int i = 0; i < allLineSpans.size(); i++) {
            MaskedSpan s = allLineSpans.get(i);
            indexed.add(new IndexedSpan(s.start(), s.end(), s.masked(), i));
        }
        indexed.sort(Comparator.comparingInt(IndexedSpan::start));

        StringBuilder redactedLine = new StringBuilder();
        int cursor = 0;
        int targetStart = 0;
        int targetEnd = 0;

        for (IndexedSpan span : indexed) {
            if (span.start() < cursor) {
                continue;
            }
            redactedLine.append(line, cursor, span.start());
            int outStart = redactedLine.length();
            redactedLine.append(span.masked());
            int outEnd = redactedLine.length();
            if (span.origIdx() == targetIdx) {
                targetStart = outStart;
                targetEnd = outEnd;
            }
            cursor = span.end();
        }
        redactedLine.append(line, cursor, line.length());

        int windowRadius = 28;
        int sliceStart = Math.max(0, targetStart - windowRadius);
        int sliceEnd = Math.min(redactedLine.length(), targetEnd + windowRadius);
        String prefix = sliceStart > 0 ? "..." : "";
        String suffix = sliceEnd < redactedLine.length() ? "..." : "";
        return prefix + redactedLine.substring(sliceStart, sliceEnd).trim() + suffix;
    }

    private static List<LineCandidate> detectRuleOnLine(
            RuleId rule,
            String line,
            Set<String> ignoredEmailDomains
    ) {
        List<LineCandidate> out = new ArrayList<>();
        switch (rule) {
            case SECRET_PRIVATE_KEY -> {
                Matcher m = PEM_LINE_RE.matcher(line);
                while (m.find()) {
                    String val = m.group();
                    out.add(new LineCandidate(rule, m.start(), m.end(), val, val.trim()));
                }
            }
            case SECRET_AWS_ACCESS_KEY -> {
                Matcher m = AWS_ACCESS_RE.matcher(line);
                while (m.find()) {
                    String val = m.group(1);
                    if (Validators.isPlaceholderSecret(val)) continue;
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), val, val));
                }
            }
            case SECRET_AWS_SECRET_KEY -> {
                Matcher m = AWS_SECRET_RE.matcher(line);
                while (m.find()) {
                    String secret = m.group(1);
                    if (Validators.isPlaceholderSecret(secret)) continue;
                    if (Validators.calculateShannonEntropy(secret) < 3.6 || !hasMultiClassEntropy(secret)) continue;
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), secret, secret));
                }
            }
            case SECRET_STRIPE_LIVE_KEY -> {
                Matcher m = STRIPE_LIVE_RE.matcher(line);
                while (m.find()) {
                    String val = m.group(1);
                    if (Validators.isPlaceholderSecret(val)) continue;
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), val, val));
                }
            }
            case SECRET_GITHUB_TOKEN -> {
                Matcher m = GITHUB_TOKEN_RE.matcher(line);
                while (m.find()) {
                    String val = m.group(1);
                    if (Validators.isPlaceholderSecret(val)) continue;
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), val, val));
                }
            }
            case SECRET_OPENAI_KEY -> {
                Matcher m = OPENAI_KEY_RE.matcher(line);
                while (m.find()) {
                    String val = m.group(1);
                    if (Validators.isPlaceholderSecret(val)) continue;
                    if (Validators.calculateShannonEntropy(val) < 3.4) continue;
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), val, val));
                }
            }
            case SECRET_SLACK_TOKEN -> {
                Matcher m = SLACK_TOKEN_RE.matcher(line);
                while (m.find()) {
                    String val = m.group(1);
                    if (Validators.isPlaceholderSecret(val)) continue;
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), val, val));
                }
            }
            case SECRET_GCP_API_KEY -> {
                Matcher m = GCP_API_KEY_RE.matcher(line);
                while (m.find()) {
                    String val = m.group(1);
                    if (Validators.isPlaceholderSecret(val)) continue;
                    if (Validators.calculateShannonEntropy(val) < 3.3) continue;
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), val, val));
                }
            }
            case SECRET_DB_CONNECTION_URI -> {
                Matcher m = DB_URI_RE.matcher(line);
                while (m.find()) {
                    String fullUri = m.group(1);
                    String password = m.group(2);
                    String lowerPass = password.toLowerCase(Locale.ROOT);
                    if (Validators.isPlaceholderSecret(password)
                            || lowerPass.equals("password")
                            || lowerPass.equals("secret")
                            || lowerPass.equals("pass123")
                            || lowerPass.equals("postgres")
                            || lowerPass.equals("admin123")) {
                        continue;
                    }
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), fullUri, fullUri));
                }
            }
            case SECRET_JWT -> {
                Matcher m = JWT_RE.matcher(line);
                while (m.find()) {
                    String token = m.group(1);
                    if (!Validators.validateJwtHeader(token)) continue;
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), token, token));
                }
            }
            case SECRET_HIGH_ENTROPY_BEARER -> {
                Matcher m = HIGH_ENTROPY_BEARER_RE.matcher(line);
                while (m.find()) {
                    String secret = m.group(1);
                    if (Validators.isPlaceholderSecret(secret)) continue;
                    if (Validators.calculateShannonEntropy(secret) < 3.5 || !hasMultiClassEntropy(secret)) continue;
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), secret, secret));
                }
            }
            case PII_IBAN -> {
                Matcher m = IBAN_CANDIDATE_RE.matcher(line);
                while (m.find()) {
                    String candidate = m.group(1);
                    Validators.IbanValidationResult check = Validators.validateIbanMod97(candidate);
                    if (!check.valid()) continue;
                    out.add(new LineCandidate(rule, m.start(1), m.end(1), candidate, check.normalized()));
                }
            }
            case PII_CREDIT_CARD -> {
                Matcher m = CREDIT_CARD_RE.matcher(line);
                while (m.find()) {
                    String candidate = m.group(1);
                    int startIdx = m.start(1);
                    String preceding = line.substring(Math.max(0, startIdx - 28), startIdx);
                    if (ANTI_CARD_CONTEXT_RE.matcher(preceding).find()
                            || TRAILING_PLUS_RE.matcher(preceding).find()) {
                        continue;
                    }
                    if (candidate.contains(" ") && candidate.contains("-")) {
                        continue;
                    }
                    Validators.CreditCardValidationResult check = Validators.validateCreditCard(candidate);
                    if (!check.valid()) continue;
                    out.add(new LineCandidate(rule, startIdx, m.end(1), candidate, check.normalized()));
                }
            }
            case PII_DE_STEUER_ID -> {
                Matcher m = STEUER_ID_RE.matcher(line);
                while (m.find()) {
                    String candidate = m.group(1);
                    int startIdx = m.start(1);
                    String preceding = line.substring(Math.max(0, startIdx - 36), startIdx);
                    if (!STEUER_ID_CONTEXT_RE.matcher(preceding).find()) continue;
                    if (!Validators.validateGermanSteuerId(candidate)) continue;
                    String normalized = WHITESPACE_RE.matcher(candidate).replaceAll("");
                    out.add(new LineCandidate(rule, startIdx, m.end(1), candidate, normalized));
                }
            }
            case PII_US_SSN -> {
                Matcher dashed = SSN_DASHED_RE.matcher(line);
                while (dashed.find()) {
                    String candidate = dashed.group(1);
                    if (!Validators.validateUsSsn(candidate)) continue;
                    out.add(new LineCandidate(
                            rule,
                            dashed.start(1),
                            dashed.end(1),
                            candidate,
                            candidate.replace("-", "")
                    ));
                }
                Matcher plain = SSN_PLAIN_RE.matcher(line);
                while (plain.find()) {
                    String candidate = plain.group(1);
                    int startIdx = plain.start(1);
                    String preceding = line.substring(Math.max(0, startIdx - 32), startIdx);
                    if (!SSN_CONTEXT_RE.matcher(preceding).find()) continue;
                    if (!Validators.validateUsSsn(candidate)) continue;
                    out.add(new LineCandidate(rule, startIdx, plain.end(1), candidate, candidate));
                }
            }
            case PII_EU_PASSPORT -> {
                Matcher m = EU_PASSPORT_RE.matcher(line);
                while (m.find()) {
                    String candidate = m.group(1);
                    int startIdx = m.start(1);
                    String preceding = line.substring(Math.max(0, startIdx - 32), startIdx);
                    if (!PASSPORT_CONTEXT_RE.matcher(preceding).find()) continue;
                    if (!Validators.validateEuPassport(candidate)) continue;
                    out.add(new LineCandidate(
                            rule,
                            startIdx,
                            m.end(1),
                            candidate,
                            candidate.toUpperCase(Locale.ROOT)
                    ));
                }
            }
            case PII_EMAIL -> {
                Matcher m = EMAIL_RE.matcher(line);
                while (m.find()) {
                    String email = m.group(1);
                    int atIdx = email.indexOf('@');
                    String local = email.substring(0, atIdx).toLowerCase(Locale.ROOT);
                    String domain = email.substring(atIdx + 1).toLowerCase(Locale.ROOT);

                    boolean ignoredPrefix = false;
                    for (String p : IGNORED_EMAIL_LOCAL_PREFIXES) {
                        if (local.startsWith(p)) {
                            ignoredPrefix = true;
                            break;
                        }
                    }

                    if (DEFAULT_IGNORED_EMAIL_DOMAINS.contains(domain)
                            || ignoredEmailDomains.contains(domain)
                            || domain.endsWith(".local")
                            || domain.endsWith(".internal")
                            || domain.endsWith(".png")
                            || domain.endsWith(".jpg")
                            || domain.endsWith(".svg")
                            || ignoredPrefix) {
                        continue;
                    }
                    out.add(new LineCandidate(
                            rule,
                            m.start(1),
                            m.end(1),
                            email,
                            email.toLowerCase(Locale.ROOT)
                    ));
                }
            }
            case PII_PHONE -> {
                Matcher intl = PHONE_INTL_RE.matcher(line);
                while (intl.find()) {
                    String candidate = intl.group(1);
                    String digits = NON_DIGITS_RE.matcher(candidate).replaceAll("");
                    if (digits.length() < 9 || digits.length() > 15) continue;
                    out.add(new LineCandidate(rule, intl.start(1), intl.end(1), candidate, "+" + digits));
                }

                Matcher local = PHONE_LOCAL_RE.matcher(line);
                while (local.find()) {
                    String candidate = local.group(1);
                    int startIdx = local.start(1);
                    String preceding = line.substring(Math.max(0, startIdx - 24), startIdx);
                    if (!PHONE_LABEL_CONTEXT_RE.matcher(preceding).find()) continue;
                    String digits = NON_DIGITS_RE.matcher(candidate).replaceAll("");
                    if (digits.length() < 8 || digits.length() > 14) continue;
                    out.add(new LineCandidate(rule, startIdx, local.end(1), candidate, digits));
                }
            }
        }
        return out;
    }

    private static List<LineCandidate> resolveLineOverlaps(List<LineCandidate> candidates) {
        List<LineCandidate> sorted = new ArrayList<>(candidates);
        sorted.sort((a, b) -> {
            int prioDiff = Integer.compare(b.priority(), a.priority());
            if (prioDiff != 0) return prioDiff;
            int lenDiff = Integer.compare(b.end() - b.start(), a.end() - a.start());
            if (lenDiff != 0) return lenDiff;
            return Integer.compare(a.start(), b.start());
        });

        List<LineCandidate> accepted = new ArrayList<>();
        for (LineCandidate cand : sorted) {
            boolean overlaps = false;
            for (LineCandidate acc : accepted) {
                if (cand.start() < acc.end() && cand.end() > acc.start()) {
                    overlaps = true;
                    break;
                }
            }
            if (!overlaps) {
                accepted.add(cand);
            }
        }
        accepted.sort(Comparator.comparingInt(LineCandidate::start));
        return accepted;
    }

    private static List<SpanMatch> resolveAbsoluteOverlaps(List<SpanMatch> spans) {
        List<SpanMatch> sorted = new ArrayList<>(spans);
        sorted.sort((a, b) -> {
            int prioDiff = Integer.compare(b.priority(), a.priority());
            if (prioDiff != 0) return prioDiff;
            int lenDiff = Integer.compare(b.absEnd() - b.absStart(), a.absEnd() - a.absStart());
            if (lenDiff != 0) return lenDiff;
            return Integer.compare(a.absStart(), b.absStart());
        });

        List<SpanMatch> accepted = new ArrayList<>();
        for (SpanMatch cand : sorted) {
            boolean overlaps = false;
            for (SpanMatch acc : accepted) {
                if (cand.absStart() < acc.absEnd() && cand.absEnd() > acc.absStart()) {
                    overlaps = true;
                    break;
                }
            }
            if (!overlaps) {
                accepted.add(cand);
            }
        }
        accepted.sort(Comparator.comparingInt(SpanMatch::absStart));
        return accepted;
    }

    /**
     * Scans raw source text and returns offset-tracked {@link SpanMatch} records for live editor
     * inspections and deterministic in-place redaction.
     * Handles multi-line PEM private key blocks as single contiguous spans.
     */
    public static List<SpanMatch> scanText(String rawText, String projectSalt, AllowlistConfig allowlist) {
        if (rawText == null || rawText.isBlank()) {
            return List.of();
        }
        AllowlistConfig cfg = allowlist == null ? AllowlistConfig.EMPTY : allowlist;
        Set<RuleId> disabledRules = cfg.disabledRules();
        Set<String> ignoredEmailDomains = cfg.ignoredEmailDomains();
        Set<String> ignoredHashes = cfg.ignoredFindingHashes();

        List<RuleId> activeRules = new ArrayList<>();
        for (RuleId r : RuleId.values()) {
            if (!disabledRules.contains(r)) {
                activeRules.add(r);
            }
        }

        List<SpanMatch> matches = new ArrayList<>();

        // 1. Multi-line PEM private key block detection (highest priority = 105)
        if (!disabledRules.contains(RuleId.SECRET_PRIVATE_KEY)) {
            Matcher pm = PEM_BLOCK_RE.matcher(rawText);
            while (pm.find()) {
                String fullBlock = pm.group();
                int absStart = pm.start();
                int absEnd = pm.end();

                int lineNumber = 1;
                int lastLf = -1;
                for (int i = 0; i < absStart; i++) {
                    if (rawText.charAt(i) == '\n') {
                        lineNumber++;
                        lastLf = i;
                    }
                }
                int columnStart = (absStart - lastLf);

                String findingHash = computeFindingHash(RuleId.SECRET_PRIVATE_KEY, fullBlock.trim(), projectSalt);
                if (ignoredHashes.contains(findingHash)) {
                    continue;
                }
                String maskedPreview = maskSensitiveValue(RuleId.SECRET_PRIVATE_KEY, fullBlock);
                matches.add(new SpanMatch(
                        RuleId.SECRET_PRIVATE_KEY,
                        RuleId.SECRET_PRIVATE_KEY.displayName(),
                        RuleId.SECRET_PRIVATE_KEY.category(),
                        RuleId.SECRET_PRIVATE_KEY.severity(),
                        RuleId.SECRET_PRIVATE_KEY.remediationHint(),
                        RuleId.SECRET_PRIVATE_KEY.redactionPlaceholder(),
                        105,
                        absStart,
                        absEnd,
                        lineNumber,
                        columnStart,
                        maskedPreview,
                        maskedPreview,
                        findingHash
                ));
            }
        }

        // 2. Line-by-line deterministic scan with exact raw-string offset tracking (handles \r\n & \n)
        int lineOffset = 0;
        int lineNumber = 1;
        int textLen = rawText.length();
        while (lineOffset <= textLen) {
            int nextLf = rawText.indexOf('\n', lineOffset);
            int rawLineEnd = (nextLf == -1) ? textLen : nextLf;
            boolean hasCr = rawLineEnd > lineOffset && rawText.charAt(rawLineEnd - 1) == '\r';
            int lineEnd = hasCr ? rawLineEnd - 1 : rawLineEnd;
            String line = rawText.substring(lineOffset, lineEnd);

            if (!line.isBlank()) {
                List<LineCandidate> rawCandidates = new ArrayList<>();
                for (RuleId rule : activeRules) {
                    rawCandidates.addAll(detectRuleOnLine(rule, line, ignoredEmailDomains));
                }

                if (!rawCandidates.isEmpty()) {
                    List<LineCandidate> resolved = resolveLineOverlaps(rawCandidates);
                    List<MaskedSpan> maskedSpans = new ArrayList<>(resolved.size());
                    for (LineCandidate hit : resolved) {
                        maskedSpans.add(new MaskedSpan(
                                hit.start(),
                                hit.end(),
                                maskSensitiveValue(hit.ruleId(), hit.rawValue())
                        ));
                    }

                    for (int idx = 0; idx < resolved.size(); idx++) {
                        LineCandidate hit = resolved.get(idx);
                        String findingHash = computeFindingHash(hit.ruleId(), hit.normalizedValue(), projectSalt);
                        if (ignoredHashes.contains(findingHash)) {
                            continue;
                        }

                        int absStart = lineOffset + hit.start();
                        int absEnd = lineOffset + hit.end();
                        String maskedPreview = maskedSpans.get(idx).masked();
                        String redactedContext = buildRedactedContextPreview(line, maskedSpans, idx);

                        matches.add(new SpanMatch(
                                hit.ruleId(),
                                hit.ruleId().displayName(),
                                hit.ruleId().category(),
                                hit.ruleId().severity(),
                                hit.ruleId().remediationHint(),
                                hit.ruleId().redactionPlaceholder(),
                                hit.priority(),
                                absStart,
                                absEnd,
                                lineNumber,
                                hit.start() + 1,
                                maskedPreview,
                                redactedContext,
                                findingHash
                        ));
                    }
                }
            }

            if (nextLf == -1) {
                break;
            }
            lineOffset = nextLf + 1;
            lineNumber++;
        }

        return resolveAbsoluteOverlaps(matches);
    }

    /**
     * Public zero-plaintext scan API for a project file.
     */
    public static List<ScanFinding> scanFileText(
            String relativePath,
            String rawText,
            String projectSalt,
            AllowlistConfig allowlist,
            String nowIso
    ) {
        String timestamp = (nowIso == null || nowIso.isBlank()) ? Instant.now().toString() : nowIso;
        List<SpanMatch> spans = scanText(rawText, projectSalt, allowlist);
        List<ScanFinding> findings = new ArrayList<>(spans.size());
        for (SpanMatch span : spans) {
            String id = relativePath + ":" + span.lineNumber() + ":" + span.columnStart()
                    + ":" + span.findingHash().substring(0, 8);
            findings.add(new ScanFinding(
                    id,
                    span.findingHash(),
                    "ACTIVE",
                    span.severity(),
                    span.category(),
                    span.ruleId(),
                    span.ruleName(),
                    relativePath,
                    span.lineNumber(),
                    span.columnStart(),
                    span.maskedPreview(),
                    span.redactedContextPreview(),
                    span.redactionPlaceholder(),
                    span.remediationHint(),
                    timestamp
            ));
        }
        return findings;
    }

    /**
     * Runtime Defense-in-Depth Guard:
     * Rejects any audit CSV or serialized report that accidentally contains raw/plaintext PII or secrets.
     * Note: Masked previews like {@code a•••@domain.de} use {@code •} (U+2022), which is not a valid email
     * local-part character in {@link #EMAIL_RE}, so clean masked reports always pass while raw PII fails immediately.
     */
    public static void assertZeroPlaintextPayload(String serializedPayload) {
        if (serializedPayload == null || serializedPayload.isBlank()) {
            return;
        }
        List<SpanMatch> leaks = scanText(serializedPayload, RUNTIME_GUARD_SALT, AllowlistConfig.EMPTY);
        if (!leaks.isEmpty()) {
            throw new PlaintextPersistenceBlockedException(
                    "Blocked export/persistence of raw sensitive pattern (" + leaks.get(0).ruleId().name() + ")"
            );
        }
    }

    /**
     * Returns all 18 deterministic rule IDs in canonical order.
     */
    public static Set<RuleId> allRuleIds() {
        return new HashSet<>(List.of(RuleId.values()));
    }
}
