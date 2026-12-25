package com.liebreichsoftware.zeroleak;

import com.liebreichsoftware.zeroleak.domain.Validators;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ValidatorsTest {

    @Test
    void ibanCountryRegistryHasAll88Iso13616Countries() {
        assertEquals(88, Validators.IBAN_COUNTRY_LENGTHS.size());
        assertEquals(22, Validators.IBAN_COUNTRY_LENGTHS.get("DE"));
        assertEquals(27, Validators.IBAN_COUNTRY_LENGTHS.get("FR"));
        assertEquals(21, Validators.IBAN_COUNTRY_LENGTHS.get("CH"));
        assertEquals(20, Validators.IBAN_COUNTRY_LENGTHS.get("AT"));
        assertEquals(18, Validators.IBAN_COUNTRY_LENGTHS.get("NL"));
    }

    @Test
    void ibanAcceptsValidMultiCountryIbansAndFormattedSpacing() {
        String[] validIbans = {
                "DE89 3704 0044 0532 0130 00",
                "DE89-3704-0044-0532-0130-00",
                "FR7630006000011234567890189",
                "GB29NWBK60161331926819",
                "CH9300762011623852957",
                "AT611904300234573201",
                "NL91ABNA0417164300",
                "ES9121000418450200051332"
        };
        for (String raw : validIbans) {
            Validators.IbanValidationResult res = Validators.validateIbanMod97(raw);
            assertTrue(res.valid(), "Expected valid IBAN: " + raw);
            assertEquals(raw.substring(0, 2), res.countryCode());
        }
    }

    @Test
    void ibanRejectsInvalidChecksumWrongLengthAndUnknownCountry() {
        assertFalse(Validators.validateIbanMod97("DE88370400440532013000").valid());
        assertFalse(Validators.validateIbanMod97("DE8937040044053201300").valid());
        assertFalse(Validators.validateIbanMod97("ZZ89370400440532013000").valid());
        assertFalse(Validators.validateIbanMod97("NOT-AN-IBAN").valid());
        assertFalse(Validators.validateIbanMod97(null).valid());
    }

    @Test
    void germanSteuerIdAcceptsValidPre2016AndPost2016Patterns() {
        assertTrue(Validators.validateGermanSteuerId("86095742719"));
        assertTrue(Validators.validateGermanSteuerId("86 095 742 719"));
        assertTrue(Validators.validateGermanSteuerId("12314561780"));
    }

    @Test
    void germanSteuerIdRejectsBadCheckDigitLeadingZeroTripleRepeatAndWrongDistribution() {
        assertFalse(Validators.validateGermanSteuerId("86095742718")); // wrong check digit
        assertFalse(Validators.validateGermanSteuerId("06095742719")); // leading zero
        assertFalse(Validators.validateGermanSteuerId("11123456780")); // 3 consecutive identical
        assertFalse(Validators.validateGermanSteuerId("12345678901")); // all 10 unique (invalid BZSt freq)
        assertFalse(Validators.validateGermanSteuerId("1234567890"));  // only 10 digits
    }

    @Test
    void creditCardAcceptsAllSixPciNetworksWithValidLuhn() {
        assertEquals(Validators.CreditCardNetwork.VISA,
                Validators.validateCreditCard("4532-0151-1283-0366").network());
        assertTrue(Validators.validateCreditCard("4532 0151 1283 0366").valid());

        assertEquals(Validators.CreditCardNetwork.MASTERCARD,
                Validators.validateCreditCard("5425233430109903").network());
        assertTrue(Validators.validateCreditCard("5425233430109903").valid());

        assertEquals(Validators.CreditCardNetwork.AMEX,
                Validators.validateCreditCard("378282246310005").network());
        assertTrue(Validators.validateCreditCard("378282246310005").valid());

        assertEquals(Validators.CreditCardNetwork.DISCOVER,
                Validators.validateCreditCard("6011111111111117").network());
        assertTrue(Validators.validateCreditCard("6011111111111117").valid());

        assertEquals(Validators.CreditCardNetwork.JCB,
                Validators.validateCreditCard("3530111333300000").network());
        assertTrue(Validators.validateCreditCard("3530111333300000").valid());

        assertEquals(Validators.CreditCardNetwork.DINERS,
                Validators.validateCreditCard("30569309025904").network());
        assertTrue(Validators.validateCreditCard("30569309025904").valid());
    }

    @Test
    void creditCardRejectsBadLuhnRepeatedDigitsAndUnknownBins() {
        assertFalse(Validators.validateCreditCard("4532015112830367").valid());
        assertFalse(Validators.validateCreditCard("4444444444444444").valid());
        assertNull(Validators.detectCreditCardNetwork("9111111111111111"));
        assertFalse(Validators.validateCreditCard("9111111111111111").valid());
    }

    @Test
    void usSsnEnforcesSsaAllocationRulesAndPlaceholderBlocklist() {
        assertTrue(Validators.validateUsSsn("246-81-3579"));
        assertTrue(Validators.validateUsSsn("246813579"));

        assertFalse(Validators.validateUsSsn("123-45-6789")); // known placeholder
        assertFalse(Validators.validateUsSsn("000-12-3456")); // area 000
        assertFalse(Validators.validateUsSsn("666-12-3456")); // area 666
        assertFalse(Validators.validateUsSsn("901-12-3456")); // area >= 900
        assertFalse(Validators.validateUsSsn("246-00-3579")); // group 00
        assertFalse(Validators.validateUsSsn("246-81-0000")); // serial 0000
        assertFalse(Validators.validateUsSsn("111-11-1111")); // repeated
    }

    @Test
    void euPassportAcceptsMajorNationalFormatsAndRejectsJunk() {
        assertTrue(Validators.validateEuPassport("C01X00T47")); // DE Reisepass
        assertTrue(Validators.validateEuPassport("12AB34567")); // FR Passeport
        assertTrue(Validators.validateEuPassport("YA1234567")); // IT/ES
        assertTrue(Validators.validateEuPassport("P1234567"));  // AT
        assertTrue(Validators.validateEuPassport("NW1234AB9")); // NL

        assertFalse(Validators.validateEuPassport("123456789")); // digits only
        assertFalse(Validators.validateEuPassport("ABCDEFGHI")); // letters only
        assertFalse(Validators.validateEuPassport("A1B2"));      // too short
    }

    @Test
    void shannonEntropyDistinguishesConstantFromRandomStrings() {
        assertEquals(0.0, Validators.calculateShannonEntropy(""), 0.0001);
        assertEquals(0.0, Validators.calculateShannonEntropy("aaaaaaaaaa"), 0.0001);
        assertTrue(Validators.calculateShannonEntropy("xK9#mP2qL8$vR4wZ7nB1cT5y") > 4.2);
    }

    @Test
    void jwtValidatorAcceptsStrictBase64UrlJsonAndRejectsMalformed() {
        String validJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                + "eyJzdWIiOiJ1c3JfOTQ4MjcxIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzMzMDAwMDAwfQ."
                + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        assertTrue(Validators.validateJwtHeader(validJwt));

        // Missing alg field (header: {"typ":"JWT"})
        assertFalse(Validators.validateJwtHeader("eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"));
        // Short signature (< 16)
        assertFalse(Validators.validateJwtHeader("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.short"));
        // Not 3 parts
        assertFalse(Validators.validateJwtHeader("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0"));
        // Non-JSON payload
        assertFalse(Validators.validateJwtHeader("eyJhbGciOiJIUzI1NiJ9.bm90LWpzb24.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"));
    }

    @Test
    void placeholderRejectionBlocksDocsTemplatesAndRepeatedDummies() {
        assertTrue(Validators.isPlaceholderSecret("AKIAIOSFODNN7EXAMPLE"));
        assertTrue(Validators.isPlaceholderSecret("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
        assertTrue(Validators.isPlaceholderSecret("<YOUR_API_KEY>"));
        assertTrue(Validators.isPlaceholderSecret("${STRIPE_SECRET}"));
        assertTrue(Validators.isPlaceholderSecret("{{secret_token}}"));
        assertTrue(Validators.isPlaceholderSecret("[REDACTED:AWS_KEY]"));
        assertTrue(Validators.isPlaceholderSecret("xxxxxxxxxxxx"));
        assertTrue(Validators.isPlaceholderSecret("changeme_12345"));

        assertFalse(Validators.isPlaceholderSecret("AKIA" + "4928174629184726"));
        assertFalse(Validators.isPlaceholderSecret("sk_" + "live_9f8e7d6c5b4a32109876543210abcdef"));
    }
}
