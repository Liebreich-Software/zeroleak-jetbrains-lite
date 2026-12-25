package com.liebreichsoftware.zeroleak;

import com.liebreichsoftware.zeroleak.domain.AllowlistConfig;
import com.liebreichsoftware.zeroleak.domain.PiiSecretDetector;
import com.liebreichsoftware.zeroleak.domain.RedactionEngine;
import com.liebreichsoftware.zeroleak.domain.RuleId;
import com.liebreichsoftware.zeroleak.domain.SpanMatch;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RedactionEngineTest {

    private static final String SALT = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    @Test
    void singleSpanRedactionPreservesSurroundingJavaCodeAndQuotes() {
        String code = "public final String awsKey = \"AKIA7391826450192837\"; // prod\n";
        List<SpanMatch> spans = PiiSecretDetector.scanText(code, SALT, AllowlistConfig.EMPTY);
        assertEquals(1, spans.size());

        String updated = RedactionEngine.redactSingleSpan(
                code,
                spans.get(0).absStart(),
                spans.get(0).absEnd(),
                spans.get(0).redactionPlaceholder()
        );
        assertEquals("public final String awsKey = \"[REDACTED:AWS_KEY]\"; // prod\n", updated);
    }

    @Test
    void multiFindingRedactionPreservesGermanUmlautsAndCrlfOffsets() {
        String input = "Kunde: Müller (München, Straße 7)\r\n"
                + "IBAN: DE89 3704 0044 0532 0130 00\r\n"
                + "Stripe: sk_" + "live_51N9x8y7z6w5v4u3t2s1r0q9p8o7n6m\r\n"
                + "Betrag: 499,00 EUR\r\n";

        RedactionEngine.RedactionResult res = RedactionEngine.redactText(input, SALT, AllowlistConfig.EMPTY, null);
        assertTrue(res.changed());
        assertEquals(2, res.redactionCount());
        assertEquals(
                "Kunde: Müller (München, Straße 7)\r\n"
                        + "IBAN: [REDACTED:IBAN]\r\n"
                        + "Stripe: [REDACTED:STRIPE_KEY]\r\n"
                        + "Betrag: 499,00 EUR\r\n",
                res.redactedText()
        );
    }

    @Test
    void multiLinePemRedactionEliminatesEntirePrivateKeyBody() {
        String yaml = "tls:\n"
                + "  key: |\n"
                + "    -----BEGIN OPENSSH PRIVATE KEY-----\n"
                + "    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ==\n"
                + "    -----END OPENSSH PRIVATE KEY-----\n"
                + "  enabled: true\n";

        RedactionEngine.RedactionResult res = RedactionEngine.redactText(yaml, SALT, AllowlistConfig.EMPTY, null);
        assertTrue(res.changed());
        assertEquals(1, res.redactionCount());
        assertTrue(res.redactedText().contains("[REDACTED:PRIVATE_KEY]"));
        assertTrue(res.redactedText().contains("enabled: true"));
        assertFalse(res.redactedText().contains("b3BlbnNzaC1rZXktdjE"));
    }

    @Test
    void onlyRuleIdsFiltersRedactionToRequestedRules() {
        String env = "IBAN=DE89370400440532013000\nAWS=AKIA7391826450192837\n";
        RedactionEngine.RedactionResult res = RedactionEngine.redactText(
                env,
                SALT,
                AllowlistConfig.EMPTY,
                Set.of(RuleId.SECRET_AWS_ACCESS_KEY)
        );
        assertEquals(1, res.redactionCount());
        assertTrue(res.redactedText().contains("DE89370400440532013000"));
        assertTrue(res.redactedText().contains("[REDACTED:AWS_KEY]"));
    }

    @Test
    void redactionActionRecordsContainZeroPlaintext() {
        String raw = "AWS=AKIA7391826450192837 IBAN=DE89370400440532013000";
        RedactionEngine.RedactionResult res = RedactionEngine.redactText(raw, SALT, AllowlistConfig.EMPTY, null);
        String serialized = res.actions().toString();
        assertFalse(serialized.contains("AKIA7391826450192837"));
        assertFalse(serialized.contains("DE89370400440532013000"));
    }

    @Test
    void cleanSourceCodeProducesNoChanges() {
        String clean = "public class Hello { public static void main(String[] a) { System.out.println(42); } }\n";
        RedactionEngine.RedactionResult res = RedactionEngine.redactText(clean, SALT, AllowlistConfig.EMPTY, null);
        assertFalse(res.changed());
        assertEquals(0, res.redactionCount());
        assertEquals(clean, res.redactedText());
    }
}
