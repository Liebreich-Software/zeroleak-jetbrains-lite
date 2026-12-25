package com.liebreichsoftware.zeroleak;

import com.liebreichsoftware.zeroleak.domain.AllowlistConfig;
import com.liebreichsoftware.zeroleak.domain.AuditCertificateGenerator;
import com.liebreichsoftware.zeroleak.domain.FindingCategory;
import com.liebreichsoftware.zeroleak.domain.PiiSecretDetector;
import com.liebreichsoftware.zeroleak.domain.RuleId;
import com.liebreichsoftware.zeroleak.domain.ScanFinding;
import com.liebreichsoftware.zeroleak.domain.Severity;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditCertificateGeneratorTest {

    private static final String SALT = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";

    @Test
    void neutralizesOwaspSpreadsheetFormulaInjectionPayloads() {
        assertEquals("\"'=cmd|' /C calc'!A0\"", AuditCertificateGenerator.sanitizeCsvCell("=cmd|' /C calc'!A0"));
        assertEquals("\"'+1+1\"", AuditCertificateGenerator.sanitizeCsvCell("+1+1"));
        assertEquals("\"'-2+3\"", AuditCertificateGenerator.sanitizeCsvCell("-2+3"));
        assertEquals("\"'@SUM(1+1)\"", AuditCertificateGenerator.sanitizeCsvCell("@SUM(1+1)"));
        assertEquals("\"'\t=HYPERLINK(\"\"http://evil\"\")\"",
                AuditCertificateGenerator.sanitizeCsvCell("\t=HYPERLINK(\"http://evil\")"));
        assertEquals("\"'  =HYPERLINK(\"\"http://evil\"\")\"",
                AuditCertificateGenerator.sanitizeCsvCell("  =HYPERLINK(\"http://evil\")"));
    }

    @Test
    void quotesRfc4180CommasDoubleQuotesAndNormalizesNewlines() {
        assertEquals("\"hello, \"\"world\"\"\"", AuditCertificateGenerator.sanitizeCsvCell("hello, \"world\""));
        assertEquals("line1 line2", AuditCertificateGenerator.sanitizeCsvCell("line1\r\nline2"));
        assertEquals("safe_value", AuditCertificateGenerator.sanitizeCsvCell("safe_value"));
    }

    @Test
    void runtimeGuardBlocksExportIfRawPlaintextPiiEntersFinding() {
        ScanFinding leakyFinding = new ScanFinding(
                "bad-id",
                "0123456789abcdef0123456789abcdef",
                "ACTIVE",
                Severity.HIGH,
                FindingCategory.PII,
                RuleId.PII_IBAN,
                RuleId.PII_IBAN.displayName(),
                "src/main/Config.java",
                12,
                5,
                "DE89370400440532013000", // RAW plaintext leak!
                "iban=DE89370400440532013000",
                "[REDACTED:IBAN]",
                "Redact",
                "2026-12-01T15:00:00Z"
        );

        assertThrows(
                PiiSecretDetector.PlaintextPersistenceBlockedException.class,
                () -> AuditCertificateGenerator.generate(List.of(leakyFinding), "demo-app", 1, "2026-12-01T15:00:00Z")
        );
    }

    @Test
    void generatesValidSha256SealedGdprCertificateWithZeroPlaintext() {
        List<ScanFinding> findings = PiiSecretDetector.scanFileText(
                ".env.production",
                "IBAN=DE89370400440532013000\nAWS=AKIA7391826450192837\n",
                SALT,
                AllowlistConfig.EMPTY,
                "2026-12-01T15:00:00Z"
        );

        AuditCertificateGenerator.AuditCertificatePack pack = AuditCertificateGenerator.generate(
                findings,
                "payments-service",
                42,
                "2026-12-01T15:00:00Z"
        );

        assertEquals(2, pack.rowCount());
        assertEquals(1, pack.bySeverity().get(Severity.CRITICAL));
        assertEquals(1, pack.bySeverity().get(Severity.HIGH));
        assertFalse(pack.csvContent().contains("DE89370400440532013000"));
        assertFalse(pack.csvContent().contains("AKIA7391826450192837"));
        assertEquals(64, pack.seal().csvSha256().length());
        assertEquals(64, pack.seal().manifestSha256().length());

        AuditCertificateGenerator.SealVerificationResult check =
                AuditCertificateGenerator.verifySeal(pack.csvContent(), pack.seal(), null);
        assertTrue(check.valid(), check.reason());
    }

    @Test
    void verifySealDetectsSingleByteCsvTampering() {
        AuditCertificateGenerator.AuditCertificatePack pack = AuditCertificateGenerator.generate(
                List.of(),
                "core-api",
                10,
                "2026-12-01T15:00:00Z"
        );

        String tamperedCsv = pack.csvContent() + "tampered\r\n";
        AuditCertificateGenerator.SealVerificationResult check =
                AuditCertificateGenerator.verifySeal(tamperedCsv, pack.seal(), null);
        assertFalse(check.valid());
        assertTrue(check.reason().contains("CSV SHA-256 mismatch"));
    }

    @Test
    void verifySealDetectsManifestMetadataTampering() {
        AuditCertificateGenerator.AuditCertificatePack pack = AuditCertificateGenerator.generate(
                List.of(),
                "core-api",
                10,
                "2026-12-01T15:00:00Z"
        );

        AuditCertificateGenerator.AuditSealMetadata tamperedSeal = new AuditCertificateGenerator.AuditSealMetadata(
                pack.seal().sealVersion(),
                pack.seal().projectName(),
                999, // altered scannedFileCount
                pack.seal().generatedAtIso(),
                pack.seal().findingCount(),
                pack.seal().csvSha256(),
                pack.seal().manifestSha256(),
                null,
                null
        );

        AuditCertificateGenerator.SealVerificationResult check =
                AuditCertificateGenerator.verifySeal(pack.csvContent(), tamperedSeal, null);
        assertFalse(check.valid());
        assertTrue(check.reason().contains("manifest SHA-256 mismatch"));
    }

    @Test
    void nativeEd25519SignatureVerifiesAndRejectsWrongKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
        KeyPair kp = kpg.generateKeyPair();
        KeyPair wrongKp = kpg.generateKeyPair();

        AuditCertificateGenerator.AuditCertificatePack pack = AuditCertificateGenerator.generate(
                List.of(),
                "signed-repo",
                5,
                "2026-12-01T15:00:00Z",
                kp.getPrivate().getEncoded(),
                kp.getPublic().getEncoded()
        );

        assertTrue(AuditCertificateGenerator.verifySeal(
                pack.csvContent(), pack.seal(), kp.getPublic().getEncoded()).valid());
        assertFalse(AuditCertificateGenerator.verifySeal(
                pack.csvContent(), pack.seal(), wrongKp.getPublic().getEncoded()).valid());
    }

    @Test
    void sealJsonContainsGdprArt32ZeroEgressMetadata() {
        AuditCertificateGenerator.AuditCertificatePack pack = AuditCertificateGenerator.generate(
                List.of(),
                "eu-bank-core",
                12,
                "2026-12-01T15:00:00Z"
        );
        String json = pack.seal().toJson();
        assertTrue(json.contains(AuditCertificateGenerator.SEAL_VERSION));
        assertTrue(json.contains("\"zeroEgressVerified\": true"));
        assertTrue(json.contains("\"plaintextPersisted\": false"));
        assertTrue(json.contains(pack.seal().csvSha256()));
    }
}
