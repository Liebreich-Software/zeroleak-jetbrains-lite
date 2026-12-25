package com.liebreichsoftware.zeroleak;

import com.liebreichsoftware.zeroleak.domain.AllowlistConfig;
import com.liebreichsoftware.zeroleak.domain.PiiSecretDetector;
import com.liebreichsoftware.zeroleak.domain.RuleId;
import com.liebreichsoftware.zeroleak.domain.SpanMatch;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PiiSecretDetectorTest {

    private static final String TEST_SALT = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void detectsMultiLinePemPrivateKeyAsSingleContiguousSpan() {
        String pem = "const key = `\n"
                + "-----BEGIN RSA PRIVATE KEY-----\n"
                + "MIIEpAIBAAKCAQEAz9fakeBase64PayloadLineOne1234567890\n"
                + "SecondLineOfKeyMaterial9876543210abcdef\n"
                + "-----END RSA PRIVATE KEY-----\n"
                + "`;\n";

        List<SpanMatch> spans = PiiSecretDetector.scanText(pem, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(1, spans.size());
        assertEquals(RuleId.SECRET_PRIVATE_KEY, spans.get(0).ruleId());
        assertEquals(2, spans.get(0).lineNumber());
        assertTrue(spans.get(0).maskedPreview().contains("PEM RSA PRIVATE KEY"));
        assertFalse(spans.get(0).maskedPreview().contains("MIIEpA"));
    }

    @Test
    void detectsAwsAccessKeyAndSuppressesAwsDocsExample() {
        String env = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
                + "PROD_AWS_KEY=AKIA7391826450192837\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(env, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(1, spans.size());
        assertEquals(RuleId.SECRET_AWS_ACCESS_KEY, spans.get(0).ruleId());
        assertEquals(2, spans.get(0).lineNumber());
        assertTrue(spans.get(0).maskedPreview().startsWith("AKIA"));
        assertFalse(spans.get(0).maskedPreview().contains("739182645019"));
    }

    @Test
    void detectsAwsSecretAccessKeyWithHighMultiClassEntropy() {
        String text = "aws_secret_access_key = \"q7Kp9Lm2Xn4Bv8Cz1Df5Gh3Jk6Mn0Pq2Rs9Tv/W+\"\n"
                + "aws_secret_access_key = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(text, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(1, spans.size());
        assertEquals(RuleId.SECRET_AWS_SECRET_KEY, spans.get(0).ruleId());
        assertEquals(1, spans.get(0).lineNumber());
    }

    @Test
    void detectsStripeLiveKeysAndIgnoresTestOrPublishableKeys() {
        String code = "STRIPE_TEST=sk_" + "test_51N9x8y7z6w5v4u3t2s1r0q9p8o7n6m\n"
                + "STRIPE_PUB=pk_" + "live_51N9x8y7z6w5v4u3t2s1r0q9p8o7n6m\n"
                + "STRIPE_LIVE=sk_" + "live_51N9x8y7z6w5v4u3t2s1r0q9p8o7n6m\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(code, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(1, spans.size());
        assertEquals(RuleId.SECRET_STRIPE_LIVE_KEY, spans.get(0).ruleId());
        assertEquals(3, spans.get(0).lineNumber());
    }

    @Test
    void detectsClassicAndFineGrainedGitHubTokens() {
        String classic = "GITHUB_TOKEN=ghp_1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R\n";
        String fine = "PAT=github_pat_11ABCDEFGH012345678901_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(classic + fine, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(2, spans.size());
        assertEquals(RuleId.SECRET_GITHUB_TOKEN, spans.get(0).ruleId());
        assertEquals(RuleId.SECRET_GITHUB_TOKEN, spans.get(1).ruleId());
    }

    @Test
    void detectsOpenAiSlackAndGcpKeys() {
        String yml = "openai: sk-" + "proj-9A8b7C6d5E4f3G2h1I0jK9lM8nO7pQ6rS5tU4vW3xY2z\n"
                + "slack: xox" + "b-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWxYz\n"
                + "gcp: AIza" + "SyD4k9M2pQ7rT1vW8xY3zB6nC5mL0jH2fG4\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(yml, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(3, spans.size());
        assertEquals(RuleId.SECRET_OPENAI_KEY, spans.get(0).ruleId());
        assertEquals(RuleId.SECRET_SLACK_TOKEN, spans.get(1).ruleId());
        assertEquals(RuleId.SECRET_GCP_API_KEY, spans.get(2).ruleId());
    }

    @Test
    void detectsDbConnectionUriWithRealPasswordAndIgnoresPlaceholders() {
        String cfg = "DEV_DB=postgresql://postgres:password@localhost:5432/dev\n"
                + "PROD_DB=postgresql://appuser:K9x!mP2qL8vR4w@db.internal.eu:5432/prod\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(cfg, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(1, spans.size());
        assertEquals(RuleId.SECRET_DB_CONNECTION_URI, spans.get(0).ruleId());
        assertTrue(spans.get(0).maskedPreview().contains("appuser:••••••••@"));
        assertFalse(spans.get(0).maskedPreview().contains("K9x!mP2qL8vR4w"));
    }

    @Test
    void detectsValidJwtAndHighEntropyBearerSecret() {
        String jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                + "eyJzdWIiOiJ1c3JfOTQ4MjcxIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzMzMDAwMDAwfQ."
                + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        String http = "Authorization: Bearer " + jwt + "\n"
                + "api_key = \"Zx9#Kp2mL8qR4vW7nB1cT5yF3hJ6\"\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(http, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(2, spans.size());
        assertEquals(RuleId.SECRET_JWT, spans.get(0).ruleId());
        assertEquals(RuleId.SECRET_HIGH_ENTROPY_BEARER, spans.get(1).ruleId());
    }

    @Test
    void detectsEuIbanAndMasksMiddleDigits() {
        String sql = "INSERT INTO payouts(iban) VALUES ('DE89 3704 0044 0532 0130 00');";
        List<SpanMatch> spans = PiiSecretDetector.scanText(sql, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(1, spans.size());
        assertEquals(RuleId.PII_IBAN, spans.get(0).ruleId());
        assertEquals("DE89••••••••••••3000", spans.get(0).maskedPreview());
    }

    @Test
    void creditCardSuppressesAntiCardContextLikeOrderAndInvoiceIds() {
        String csv = "order_id: 4532015112830366\n"
                + "invoice: 5425233430109903\n"
                + "card_number: 4532-0151-1283-0366\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(csv, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(1, spans.size());
        assertEquals(RuleId.PII_CREDIT_CARD, spans.get(0).ruleId());
        assertEquals(3, spans.get(0).lineNumber());
    }

    @Test
    void germanSteuerIdRequiresExplicitTaxContext() {
        String text = "timestamp_ms = 86095742719\n"
                + "Steuer-ID: 86 095 742 719\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(text, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(1, spans.size());
        assertEquals(RuleId.PII_DE_STEUER_ID, spans.get(0).ruleId());
        assertEquals(2, spans.get(0).lineNumber());
    }

    @Test
    void detectsUsSsnAndContextAnchoredEuPassport() {
        String doc = "Employee SSN: 246-81-3579\n"
                + "Reisepass Nr: C01X00T47\n"
                + "BuildCode: C01X00T47\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(doc, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(2, spans.size());
        assertEquals(RuleId.PII_US_SSN, spans.get(0).ruleId());
        assertEquals(RuleId.PII_EU_PASSPORT, spans.get(1).ruleId());
        assertEquals(2, spans.get(1).lineNumber());
    }

    @Test
    void emailRuleRespectsDefaultIgnoresAndCustomCorporateAllowlist() {
        String text = "docs@example.com\n"
                + "noreply@customer-bank.de\n"
                + "dev@acme-internal.de\n"
                + "maria.schmidt@kundenbank.de\n";
        AllowlistConfig allowlist = new AllowlistConfig(Set.of(), Set.of("acme-internal.de"), Set.of());
        List<SpanMatch> spans = PiiSecretDetector.scanText(text, TEST_SALT, allowlist);
        assertEquals(1, spans.size());
        assertEquals(RuleId.PII_EMAIL, spans.get(0).ruleId());
        assertEquals("m•••@kundenbank.de", spans.get(0).maskedPreview());
    }

    @Test
    void phoneRuleDetectsInternationalAndContextLabeledLocalPhones() {
        String text = "Hotline: +49 30 12345678\n"
                + "Telefon: 030 98765432\n"
                + "Port: 03098765432\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(text, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(2, spans.size());
        assertEquals(RuleId.PII_PHONE, spans.get(0).ruleId());
        assertEquals(RuleId.PII_PHONE, spans.get(1).ruleId());
    }

    @Test
    void siblingSafeContextPreviewNeverLeaksAdjacentSecretOnSameLine() {
        String line = "iban=DE89370400440532013000 key=AKIA7391826450192837";
        List<SpanMatch> spans = PiiSecretDetector.scanText(line, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(2, spans.size());
        for (SpanMatch span : spans) {
            assertFalse(span.redactedContextPreview().contains("37040044053201"));
            assertFalse(span.redactedContextPreview().contains("739182645019"));
        }
    }

    @Test
    void allowlistCanDisableRuleOrSuppressSpecificFindingHash() {
        String text = "iban=DE89370400440532013000";
        List<SpanMatch> initial = PiiSecretDetector.scanText(text, TEST_SALT, AllowlistConfig.EMPTY);
        assertEquals(1, initial.size());

        AllowlistConfig byRule = new AllowlistConfig(Set.of(RuleId.PII_IBAN), Set.of(), Set.of());
        assertTrue(PiiSecretDetector.scanText(text, TEST_SALT, byRule).isEmpty());

        AllowlistConfig byHash = new AllowlistConfig(Set.of(), Set.of(), Set.of(initial.get(0).findingHash()));
        assertTrue(PiiSecretDetector.scanText(text, TEST_SALT, byHash).isEmpty());
    }

    @Test
    void hmacFindingHashIsDeterministicPerSaltAndIsolatedAcrossProjects() {
        String h1 = PiiSecretDetector.computeFindingHash(RuleId.PII_IBAN, "DE89370400440532013000", TEST_SALT);
        String h2 = PiiSecretDetector.computeFindingHash(RuleId.PII_IBAN, "DE89370400440532013000", TEST_SALT);
        String hOther = PiiSecretDetector.computeFindingHash(RuleId.PII_IBAN, "DE89370400440532013000", "different-salt-9999");

        assertEquals(32, h1.length());
        assertEquals(h1, h2);
        assertNotEquals(h1, hOther);
    }
}
