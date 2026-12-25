package com.liebreichsoftware.zeroleak.domain;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Deterministic cryptographic/checksum validators &amp; entropy analyzers for ZeroLeak JetBrains Guard.
 * 100% pure Java 21, zero external dependencies, zero network access.
 * Exact deterministic parity with ZeroLeak core validators.
 */
public final class Validators {

    private Validators() {
    }

    /**
     * All 88 ISO 13616 IBAN country lengths (exact parity with ZeroLeak core).
     */
    public static final Map<String, Integer> IBAN_COUNTRY_LENGTHS = Map.ofEntries(
            Map.entry("AD", 24),
            Map.entry("AE", 23),
            Map.entry("AL", 28),
            Map.entry("AT", 20),
            Map.entry("AZ", 28),
            Map.entry("BA", 20),
            Map.entry("BE", 16),
            Map.entry("BG", 22),
            Map.entry("BH", 22),
            Map.entry("BI", 27),
            Map.entry("BR", 29),
            Map.entry("BY", 28),
            Map.entry("CH", 21),
            Map.entry("CR", 22),
            Map.entry("CY", 28),
            Map.entry("CZ", 24),
            Map.entry("DE", 22),
            Map.entry("DJ", 27),
            Map.entry("DK", 18),
            Map.entry("DO", 28),
            Map.entry("EE", 20),
            Map.entry("EG", 29),
            Map.entry("ES", 24),
            Map.entry("FI", 18),
            Map.entry("FK", 18),
            Map.entry("FO", 18),
            Map.entry("FR", 27),
            Map.entry("GB", 22),
            Map.entry("GE", 22),
            Map.entry("GI", 23),
            Map.entry("GL", 18),
            Map.entry("GR", 27),
            Map.entry("GT", 28),
            Map.entry("HR", 21),
            Map.entry("HU", 28),
            Map.entry("IE", 22),
            Map.entry("IL", 23),
            Map.entry("IQ", 23),
            Map.entry("IS", 26),
            Map.entry("IT", 27),
            Map.entry("JO", 30),
            Map.entry("KW", 30),
            Map.entry("KZ", 20),
            Map.entry("LB", 28),
            Map.entry("LC", 32),
            Map.entry("LI", 21),
            Map.entry("LT", 20),
            Map.entry("LU", 20),
            Map.entry("LV", 21),
            Map.entry("LY", 25),
            Map.entry("MC", 27),
            Map.entry("MD", 24),
            Map.entry("ME", 22),
            Map.entry("MK", 19),
            Map.entry("MN", 20),
            Map.entry("MR", 27),
            Map.entry("MT", 31),
            Map.entry("MU", 30),
            Map.entry("NI", 28),
            Map.entry("NL", 18),
            Map.entry("NO", 15),
            Map.entry("OM", 23),
            Map.entry("PK", 24),
            Map.entry("PL", 28),
            Map.entry("PS", 29),
            Map.entry("PT", 25),
            Map.entry("QA", 29),
            Map.entry("RO", 24),
            Map.entry("RS", 22),
            Map.entry("RU", 33),
            Map.entry("SA", 24),
            Map.entry("SC", 31),
            Map.entry("SD", 18),
            Map.entry("SE", 24),
            Map.entry("SI", 19),
            Map.entry("SK", 24),
            Map.entry("SM", 27),
            Map.entry("SO", 23),
            Map.entry("ST", 25),
            Map.entry("SV", 28),
            Map.entry("TL", 23),
            Map.entry("TN", 24),
            Map.entry("TR", 26),
            Map.entry("UA", 29),
            Map.entry("VA", 22),
            Map.entry("VG", 24),
            Map.entry("XK", 20),
            Map.entry("YE", 30)
    );

    public record IbanValidationResult(boolean valid, String normalized, String countryCode) {
    }

    public enum CreditCardNetwork {
        VISA,
        MASTERCARD,
        AMEX,
        DISCOVER,
        JCB,
        DINERS
    }

    public record CreditCardValidationResult(boolean valid, CreditCardNetwork network, String normalized) {
    }

    private static final Pattern WS_OR_DASH = Pattern.compile("[\\s-]+");
    private static final Pattern IBAN_BASIC = Pattern.compile("^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$");
    private static final Pattern DIGITS_13_19 = Pattern.compile("^[0-9]{13,19}$");
    private static final Pattern REPEATED_DIGIT = Pattern.compile("^([0-9])\\1+$");
    private static final Pattern VISA_PREFIX = Pattern.compile("^4");
    private static final Pattern MC_PREFIX = Pattern.compile(
            "^(?:5[1-5]|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720)"
    );
    private static final Pattern AMEX_PREFIX = Pattern.compile("^3[47]");
    private static final Pattern DISCOVER_PREFIX = Pattern.compile("^(?:6011|65|64[4-9])");
    private static final Pattern JCB_PREFIX = Pattern.compile("^35(?:2[89]|[3-8][0-9])");
    private static final Pattern DINERS_PREFIX = Pattern.compile("^3(?:0[0-5]|[68])");

    private static final Pattern STEUER_ID_DIGITS = Pattern.compile("^[1-9][0-9]{10}$");
    private static final Pattern SSN_DIGITS = Pattern.compile("^[0-9]{9}$");
    private static final Pattern SSN_REPEATED = Pattern.compile("^([0-9])\\1{8}$");

    private static final Pattern HAS_UPPER = Pattern.compile("[A-Z]");
    private static final Pattern HAS_DIGIT = Pattern.compile("[0-9]");
    private static final Pattern REPEATED_ALNUM = Pattern.compile("^([A-Z0-9])\\1+$");
    private static final Pattern DE_PASSPORT = Pattern.compile("^[CFGHJKLMNPRTVWXYZ][CFGHJKLMNPRTVWXYZ0-9]{8}$");
    private static final Pattern FR_PASSPORT = Pattern.compile("^[0-9]{2}[A-Z]{2}[0-9]{5}$");
    private static final Pattern EU_PASSPORT_1 = Pattern.compile("^[A-Z]{2}[0-9]{6,7}$");
    private static final Pattern EU_PASSPORT_2 = Pattern.compile("^[A-Z]{3}[0-9]{6}$");
    private static final Pattern AT_PASSPORT = Pattern.compile("^[A-Z][0-9]{7}$");
    private static final Pattern NL_PASSPORT = Pattern.compile("^[A-Z]{2}[A-Z0-9]{6}[0-9]$");

    private static final Pattern TEMPLATE_ANGLE = Pattern.compile("^<[^>]+>$");
    private static final Pattern TEMPLATE_DOLLAR = Pattern.compile("^\\$\\{[^}]+\\}$");
    private static final Pattern TEMPLATE_MUSTACHE = Pattern.compile("^\\{\\{[^}]+\\}\\}$");
    private static final Pattern TEMPLATE_BRACKET = Pattern.compile("^\\[[^\\]]+\\]$");
    private static final Pattern REPEATED_DUMMY = Pattern.compile("^([a-zA-Z0-9*xX_-])\\1{5,}$");

    private static final Set<String> KNOWN_PLACEHOLDER_SSNS = Set.of(
            "123456789",
            "987654321",
            "078051120",
            "219099999",
            "457555462"
    );

    private static final List<String> PLACEHOLDER_FRAGMENTS = List.of(
            "example",
            "sample",
            "dummy",
            "placeholder",
            "changeme",
            "your_api_key",
            "your-api-key",
            "your_secret",
            "your-secret",
            "your_token",
            "your-token",
            "your_password",
            "replace_me",
            "replace-me",
            "insert_here",
            "fake_key",
            "test_key",
            "akiaiosfodnn7example",
            "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey"
    );

    /**
     * Validates an IBAN according to ISO 13616 (exact per-country length) and ISO 7064 Mod-97-10.
     */
    public static IbanValidationResult validateIbanMod97(String raw) {
        if (raw == null) {
            return new IbanValidationResult(false, "", "");
        }
        String normalized = WS_OR_DASH.matcher(raw).replaceAll("").toUpperCase(Locale.ROOT);
        if (!IBAN_BASIC.matcher(normalized).matches()) {
            return new IbanValidationResult(false, normalized, "");
        }

        String countryCode = normalized.substring(0, 2);
        Integer expectedLength = IBAN_COUNTRY_LENGTHS.get(countryCode);
        if (expectedLength == null || normalized.length() != expectedLength) {
            return new IbanValidationResult(false, normalized, countryCode);
        }

        String rearranged = normalized.substring(4) + normalized.substring(0, 4);

        int remainder = 0;
        for (int i = 0; i < rearranged.length(); i++) {
            char ch = rearranged.charAt(i);
            if (ch >= '0' && ch <= '9') {
                remainder = (remainder * 10 + (ch - '0')) % 97;
            } else if (ch >= 'A' && ch <= 'Z') {
                int val = ch - 'A' + 10;
                remainder = (remainder * 100 + val) % 97;
            } else {
                return new IbanValidationResult(false, normalized, countryCode);
            }
        }

        return new IbanValidationResult(remainder == 1, normalized, countryCode);
    }

    /**
     * Standard Luhn (Mod-10) check digit validator.
     */
    public static boolean validateLuhn(String rawDigits) {
        if (rawDigits == null) {
            return false;
        }
        String digits = WS_OR_DASH.matcher(rawDigits).replaceAll("");
        if (!DIGITS_13_19.matcher(digits).matches()) {
            return false;
        }
        if (REPEATED_DIGIT.matcher(digits).matches()) {
            return false;
        }

        int sum = 0;
        boolean shouldDouble = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int n = digits.charAt(i) - '0';
            if (shouldDouble) {
                n *= 2;
                if (n > 9) {
                    n -= 9;
                }
            }
            sum += n;
            shouldDouble = !shouldDouble;
        }
        return sum % 10 == 0;
    }

    /**
     * Matches strict PCI IIN/BIN ranges and card lengths.
     */
    public static CreditCardNetwork detectCreditCardNetwork(String rawDigits) {
        if (rawDigits == null) {
            return null;
        }
        String digits = WS_OR_DASH.matcher(rawDigits).replaceAll("");
        int len = digits.length();

        if (VISA_PREFIX.matcher(digits).find() && (len == 13 || len == 16 || len == 19)) {
            return CreditCardNetwork.VISA;
        }
        if (MC_PREFIX.matcher(digits).find() && len == 16) {
            return CreditCardNetwork.MASTERCARD;
        }
        if (AMEX_PREFIX.matcher(digits).find() && len == 15) {
            return CreditCardNetwork.AMEX;
        }
        if (DISCOVER_PREFIX.matcher(digits).find() && (len == 16 || len == 19)) {
            return CreditCardNetwork.DISCOVER;
        }
        if (JCB_PREFIX.matcher(digits).find() && len == 16) {
            return CreditCardNetwork.JCB;
        }
        if (DINERS_PREFIX.matcher(digits).find() && len == 14) {
            return CreditCardNetwork.DINERS;
        }
        return null;
    }

    public static CreditCardValidationResult validateCreditCard(String raw) {
        if (raw == null) {
            return new CreditCardValidationResult(false, null, "");
        }
        String normalized = WS_OR_DASH.matcher(raw).replaceAll("");
        CreditCardNetwork network = detectCreditCardNetwork(normalized);
        if (network == null) {
            return new CreditCardValidationResult(false, null, normalized);
        }
        return new CreditCardValidationResult(validateLuhn(normalized), network, normalized);
    }

    /**
     * Validates a German 11-digit Steuer-ID (IdNr) per official BZSt specification:
     * - Exactly 11 digits, leading digit != 0
     * - First 10 digits: 1 digit appears twice &amp; 8 once (pre-2016) OR 1 appears thrice &amp; 7 once (2016+)
     * - Never 3 consecutive identical digits in the first 10 digits
     * - 11th digit matches ISO/IEC 7064, MOD 11,10 check digit
     */
    public static boolean validateGermanSteuerId(String raw) {
        if (raw == null) {
            return false;
        }
        String digits = WS_OR_DASH.matcher(raw).replaceAll("");
        if (!STEUER_ID_DIGITS.matcher(digits).matches()) {
            return false;
        }

        for (int i = 0; i <= 7; i++) {
            if (digits.charAt(i) == digits.charAt(i + 1) && digits.charAt(i + 1) == digits.charAt(i + 2)) {
                return false;
            }
        }

        Map<Character, Integer> freq = new HashMap<>();
        for (int i = 0; i < 10; i++) {
            char ch = digits.charAt(i);
            freq.merge(ch, 1, Integer::sum);
        }

        List<Integer> counts = new ArrayList<>(freq.values());
        counts.sort(Collections.reverseOrder());

        boolean validTwoPattern = counts.size() == 9 && counts.get(0) == 2 && counts.get(1) == 1;
        boolean validThreePattern = counts.size() == 8 && counts.get(0) == 3 && counts.get(1) == 1;
        if (!validTwoPattern && !validThreePattern) {
            return false;
        }

        int product = 10;
        for (int i = 0; i < 10; i++) {
            int d = digits.charAt(i) - '0';
            int sum = (d + product) % 10;
            if (sum == 0) {
                sum = 10;
            }
            product = (2 * sum) % 11;
        }

        int expectedCheckDigit = 11 - product;
        if (expectedCheckDigit == 10) {
            expectedCheckDigit = 0;
        }

        return expectedCheckDigit == (digits.charAt(10) - '0');
    }

    /**
     * Validates a US Social Security Number against official SSA structural allocation rules.
     */
    public static boolean validateUsSsn(String raw) {
        if (raw == null) {
            return false;
        }
        String digits = WS_OR_DASH.matcher(raw).replaceAll("");
        if (!SSN_DIGITS.matcher(digits).matches()) {
            return false;
        }
        if (SSN_REPEATED.matcher(digits).matches() || KNOWN_PLACEHOLDER_SSNS.contains(digits)) {
            return false;
        }

        int area = Integer.parseInt(digits.substring(0, 3));
        int group = Integer.parseInt(digits.substring(3, 5));
        int serial = Integer.parseInt(digits.substring(5, 9));

        if (area == 0 || area == 666 || area >= 900) {
            return false;
        }
        return group != 0 && serial != 0;
    }

    /**
     * Validates major EU passport number structures (always used with explicit passport context).
     */
    public static boolean validateEuPassport(String raw) {
        if (raw == null) {
            return false;
        }
        String normalized = WS_OR_DASH.matcher(raw).replaceAll("").toUpperCase(Locale.ROOT);
        if (normalized.length() < 8 || normalized.length() > 9) {
            return false;
        }
        if (!HAS_UPPER.matcher(normalized).find() || !HAS_DIGIT.matcher(normalized).find()) {
            return false;
        }
        if (REPEATED_ALNUM.matcher(normalized).matches()) {
            return false;
        }

        if (DE_PASSPORT.matcher(normalized).matches()) {
            return true;
        }
        if (FR_PASSPORT.matcher(normalized).matches()) {
            return true;
        }
        if (EU_PASSPORT_1.matcher(normalized).matches() || EU_PASSPORT_2.matcher(normalized).matches()) {
            return true;
        }
        return AT_PASSPORT.matcher(normalized).matches() || NL_PASSPORT.matcher(normalized).matches();
    }

    /**
     * Computes Shannon entropy (bits per character).
     */
    public static double calculateShannonEntropy(String value) {
        if (value == null || value.isEmpty()) {
            return 0.0;
        }
        Map<Character, Integer> counts = new HashMap<>();
        for (int i = 0; i < value.length(); i++) {
            counts.merge(value.charAt(i), 1, Integer::sum);
        }
        double entropy = 0.0;
        double len = value.length();
        double log2 = Math.log(2.0);
        for (int count : counts.values()) {
            double p = count / len;
            entropy -= p * (Math.log(p) / log2);
        }
        return entropy;
    }

    /**
     * Validates that a candidate JWT has a valid Base64URL JSON header with string {@code alg}
     * (length 2..24) and a valid JSON object payload. Zero third-party JSON dependencies.
     */
    public static boolean validateJwtHeader(String token) {
        if (token == null) {
            return false;
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            return false;
        }
        String headerB64 = parts[0];
        String payloadB64 = parts[1];
        String signatureB64 = parts[2];
        if (headerB64.isEmpty() || payloadB64.isEmpty() || signatureB64.length() < 16) {
            return false;
        }

        try {
            String headerJson = new String(Base64.getUrlDecoder().decode(headerB64), StandardCharsets.UTF_8);
            Map<String, Object> headerObj = MiniJsonParser.parseObject(headerJson);
            if (headerObj == null) {
                return false;
            }
            Object algObj = headerObj.get("alg");
            if (!(algObj instanceof String alg) || alg.length() < 2 || alg.length() > 24) {
                return false;
            }

            String payloadJson = new String(Base64.getUrlDecoder().decode(payloadB64), StandardCharsets.UTF_8);
            Map<String, Object> payloadObj = MiniJsonParser.parseObject(payloadJson);
            return payloadObj != null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Rejects documentation placeholders, template variables, and repeated dummy strings.
     */
    public static boolean isPlaceholderSecret(String value) {
        if (value == null) {
            return true;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return true;
        }
        if (TEMPLATE_ANGLE.matcher(trimmed).matches()
                || TEMPLATE_DOLLAR.matcher(trimmed).matches()
                || TEMPLATE_MUSTACHE.matcher(trimmed).matches()
                || TEMPLATE_BRACKET.matcher(trimmed).matches()) {
            return true;
        }
        if (REPEATED_DUMMY.matcher(trimmed).matches()) {
            return true;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        for (String fragment : PLACEHOLDER_FRAGMENTS) {
            if (lower.contains(fragment)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Strict zero-dependency recursive-descent RFC-8259 JSON parser used solely
     * for local JWT header/payload structure verification.
     */
    static final class MiniJsonParser {
        private final String src;
        private int pos;

        private MiniJsonParser(String src) {
            this.src = src;
            this.pos = 0;
        }

        static Map<String, Object> parseObject(String json) {
            if (json == null || json.isBlank()) {
                return null;
            }
            try {
                MiniJsonParser parser = new MiniJsonParser(json);
                parser.skipWs();
                if (parser.pos >= parser.src.length() || parser.src.charAt(parser.pos) != '{') {
                    return null;
                }
                Map<String, Object> obj = parser.readObject();
                parser.skipWs();
                if (parser.pos != parser.src.length()) {
                    return null;
                }
                return obj;
            } catch (IllegalArgumentException e) {
                return null;
            }
        }

        private void skipWs() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private Map<String, Object> readObject() {
            expect('{');
            Map<String, Object> map = new HashMap<>();
            skipWs();
            if (peek('}')) {
                pos++;
                return map;
            }
            while (true) {
                skipWs();
                String key = readString();
                skipWs();
                expect(':');
                skipWs();
                Object val = readValue();
                map.put(key, val);
                skipWs();
                if (peek(',')) {
                    pos++;
                } else if (peek('}')) {
                    pos++;
                    return map;
                } else {
                    throw new IllegalArgumentException("Expected ',' or '}'");
                }
            }
        }

        private List<Object> readArray() {
            expect('[');
            List<Object> list = new ArrayList<>();
            skipWs();
            if (peek(']')) {
                pos++;
                return list;
            }
            while (true) {
                skipWs();
                list.add(readValue());
                skipWs();
                if (peek(',')) {
                    pos++;
                } else if (peek(']')) {
                    pos++;
                    return list;
                } else {
                    throw new IllegalArgumentException("Expected ',' or ']'");
                }
            }
        }

        private Object readValue() {
            if (pos >= src.length()) {
                throw new IllegalArgumentException("Unexpected end of JSON");
            }
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> readObject();
                case '[' -> readArray();
                case '"' -> readString();
                case 't' -> readLiteral("true", Boolean.TRUE);
                case 'f' -> readLiteral("false", Boolean.FALSE);
                case 'n' -> readLiteral("null", null);
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield readNumber();
                    }
                    throw new IllegalArgumentException("Unexpected char: " + c);
                }
            };
        }

        private String readString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated escape");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > src.length()) {
                                throw new IllegalArgumentException("Invalid unicode escape");
                            }
                            int code = Integer.parseInt(src.substring(pos, pos + 4), 16);
                            sb.append((char) code);
                            pos += 4;
                        }
                        default -> throw new IllegalArgumentException("Invalid escape: " + esc);
                    }
                } else if (c < 0x20) {
                    throw new IllegalArgumentException("Control char in string");
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string");
        }

        private Object readLiteral(String literal, Object value) {
            if (!src.startsWith(literal, pos)) {
                throw new IllegalArgumentException("Expected " + literal);
            }
            pos += literal.length();
            return value;
        }

        private Number readNumber() {
            int start = pos;
            if (peek('-')) {
                pos++;
            }
            if (pos >= src.length()) {
                throw new IllegalArgumentException("Invalid number");
            }
            if (peek('0')) {
                pos++;
            } else if (src.charAt(pos) >= '1' && src.charAt(pos) <= '9') {
                while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                }
            } else {
                throw new IllegalArgumentException("Invalid number digit");
            }
            boolean isFloat = false;
            if (peek('.')) {
                isFloat = true;
                pos++;
                int fracStart = pos;
                while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                }
                if (pos == fracStart) {
                    throw new IllegalArgumentException("Missing fractional digits");
                }
            }
            if (peek('e') || peek('E')) {
                isFloat = true;
                pos++;
                if (peek('+') || peek('-')) {
                    pos++;
                }
                int expStart = pos;
                while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                }
                if (pos == expStart) {
                    throw new IllegalArgumentException("Missing exponent digits");
                }
            }
            String raw = src.substring(start, pos);
            return isFloat ? Double.parseDouble(raw) : Long.parseLong(raw);
        }

        private boolean peek(char expected) {
            return pos < src.length() && src.charAt(pos) == expected;
        }

        private void expect(char expected) {
            if (pos >= src.length() || src.charAt(pos) != expected) {
                throw new IllegalArgumentException("Expected '" + expected + "'");
            }
            pos++;
        }
    }
}
