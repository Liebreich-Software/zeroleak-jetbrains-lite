package com.liebreichsoftware.zeroleak;

import com.liebreichsoftware.zeroleak.domain.AllowlistConfig;
import com.liebreichsoftware.zeroleak.domain.AuditCertificateGenerator;
import com.liebreichsoftware.zeroleak.domain.PiiSecretDetector;
import com.liebreichsoftware.zeroleak.domain.RedactionEngine;
import com.liebreichsoftware.zeroleak.domain.RuleId;
import com.liebreichsoftware.zeroleak.domain.ScanFinding;
import com.liebreichsoftware.zeroleak.domain.Validators;
import com.liebreichsoftware.zeroleak.intellij.ZeroLeakFileFilter;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;

/**
 * Zero-dependency pure Java 21 self-test harness so the domain &amp; filter suite can also be
 * compiled and executed with bare {@code javac} + {@code java} without downloading Gradle/JUnit.
 */
public final class ZeroLeakSelfTestMain {

    private static int passed = 0;

    private static void check(boolean condition, String label) {
        if (!condition) {
            throw new AssertionError("FAILED: " + label);
        }
        passed++;
    }

    public static void main(String[] args) throws Exception {
        String salt = PiiSecretDetector.generateProjectSalt();

        check(Validators.IBAN_COUNTRY_LENGTHS.size() == 88, "88 ISO 13616 IBAN countries");
        check(Validators.validateIbanMod97("DE89 3704 0044 0532 0130 00").valid(), "Valid DE IBAN");
        check(!Validators.validateIbanMod97("DE88 3704 0044 0532 0130 00").valid(), "Invalid DE IBAN");
        check(Validators.validateGermanSteuerId("86095742719"), "Valid DE Steuer-ID (2x)");
        check(Validators.validateGermanSteuerId("12314561780"), "Valid DE Steuer-ID (3x)");
        check(!Validators.validateGermanSteuerId("86095742718"), "Invalid DE Steuer-ID");
        check(Validators.validateCreditCard("4532-0151-1283-0366").valid(), "Valid Visa Luhn+BIN");
        check(!Validators.validateCreditCard("4532-0151-1283-0367").valid(), "Invalid Visa Luhn");
        check(Validators.validateUsSsn("246-81-3579"), "Valid US SSN");
        check(!Validators.validateUsSsn("123-45-6789"), "Placeholder US SSN blocked");
        check(Validators.validateEuPassport("C01X00T47"), "Valid DE Reisepass");
        check(Validators.isPlaceholderSecret("AKIAIOSFODNN7EXAMPLE"), "AWS doc key blocked");

        String sample = "IBAN=DE89370400440532013000\n"
                + "AWS=AKIA" + "7391826450192837\n"
                + "STRIPE=sk_" + "live_51N9x8y7z6w5v4u3t2s1r0q9p8o7n6m\n"
                + "Steuer-ID: 86095742719\n";
        List<ScanFinding> findings = PiiSecretDetector.scanFileText(
                ".env", sample, salt, AllowlistConfig.EMPTY, "2026-12-01T15:00:00Z");
        check(findings.size() == 4, "4 findings detected in sample .env");

        RedactionEngine.RedactionResult red = RedactionEngine.redactText(sample, salt, AllowlistConfig.EMPTY, null);
        check(red.changed() && red.redactionCount() == 4, "All 4 spans redacted cleanly");
        check(!red.redactedText().contains("DE89370400440532013000"), "No plaintext IBAN after redaction");

        check(AuditCertificateGenerator.sanitizeCsvCell("  =HYPERLINK(\"x\")").startsWith("\"'"),
                "OWASP leading-space formula neutralized");

        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        AuditCertificateGenerator.AuditCertificatePack pack = AuditCertificateGenerator.generate(
                findings, "selftest", 1, "2026-12-01T15:00:00Z",
                kp.getPrivate().getEncoded(), kp.getPublic().getEncoded());
        check(AuditCertificateGenerator.verifySeal(
                pack.csvContent(), pack.seal(), kp.getPublic().getEncoded()).valid(),
                "SHA-256 + Ed25519 seal valid");
        check(!AuditCertificateGenerator.verifySeal(
                pack.csvContent() + "x", pack.seal(), kp.getPublic().getEncoded()).valid(),
                "Tampered CSV rejected");

        check(ZeroLeakFileFilter.isScannable(".env.production", 128, false), "Filter accepts .env.production");
        check(!ZeroLeakFileFilter.isScannable(".git/config", 128, false), "Filter blocks .git/");
        check(RuleId.values().length == 18, "Exact 18 deterministic rules registered");

        System.out.println("ZEROLEAK_SELFTEST_PASS: " + passed + " checks passed (0 failed).");
    }
}
