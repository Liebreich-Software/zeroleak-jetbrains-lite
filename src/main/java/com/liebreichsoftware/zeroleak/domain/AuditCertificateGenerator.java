package com.liebreichsoftware.zeroleak.domain;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.EnumMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * Generates OWASP formula-injection hardened RFC-4180 CSV reports and tamper-evident
 * {@code ZEROLEAK_JETBRAINS_AUDIT_SEAL_V1} GDPR Art. 32 compliance seals
 * (SHA-256 + optional native Java 21 Ed25519 digital signature).
 * <p>
 * Enforces runtime zero-plaintext verification before returning.
 */
public final class AuditCertificateGenerator {

    public static final String SEAL_VERSION = "ZEROLEAK_JETBRAINS_AUDIT_SEAL_V1";
    private static final HexFormat HEX = HexFormat.of();

    private static final List<String> CSV_HEADERS = List.of(
            "Finding ID",
            "Finding Hash (HMAC-SHA256)",
            "Status",
            "Severity",
            "Category",
            "Rule ID",
            "Rule Name",
            "File Path",
            "Line",
            "Column",
            "Masked Preview (Zero Plaintext)",
            "Redacted Context Preview",
            "Redaction Placeholder",
            "Remediation Hint",
            "Detected At (UTC)"
    );

    private AuditCertificateGenerator() {
    }

    public record AuditSealMetadata(
            String sealVersion,
            String projectName,
            int scannedFileCount,
            String generatedAtIso,
            int findingCount,
            String csvSha256,
            String manifestSha256,
            String ed25519SignatureBase64,
            String ed25519PublicKeyBase64
    ) {
        public String toJson() {
            StringBuilder sb = new StringBuilder();
            sb.append("{\n");
            sb.append("  \"sealVersion\": \"").append(escapeJson(sealVersion)).append("\",\n");
            sb.append("  \"standard\": \"GDPR Art. 32 / ISO 27001 A.8.11\",\n");
            sb.append("  \"zeroEgressVerified\": true,\n");
            sb.append("  \"plaintextPersisted\": false,\n");
            sb.append("  \"projectName\": \"").append(escapeJson(projectName)).append("\",\n");
            sb.append("  \"scannedFileCount\": ").append(scannedFileCount).append(",\n");
            sb.append("  \"generatedAtIso\": \"").append(escapeJson(generatedAtIso)).append("\",\n");
            sb.append("  \"findingCount\": ").append(findingCount).append(",\n");
            sb.append("  \"csvSha256\": \"").append(escapeJson(csvSha256)).append("\",\n");
            sb.append("  \"manifestSha256\": \"").append(escapeJson(manifestSha256)).append("\"");
            if (ed25519SignatureBase64 != null && !ed25519SignatureBase64.isEmpty()) {
                sb.append(",\n  \"ed25519SignatureBase64\": \"").append(escapeJson(ed25519SignatureBase64)).append("\"");
            }
            if (ed25519PublicKeyBase64 != null && !ed25519PublicKeyBase64.isEmpty()) {
                sb.append(",\n  \"ed25519PublicKeyBase64\": \"").append(escapeJson(ed25519PublicKeyBase64)).append("\"");
            }
            sb.append("\n}\n");
            return sb.toString();
        }
    }

    public record AuditCertificatePack(
            String csvFilename,
            String sealFilename,
            String generatedAtIso,
            int rowCount,
            String csvContent,
            AuditSealMetadata seal,
            Map<Severity, Integer> bySeverity,
            Map<FindingCategory, Integer> byCategory
    ) {
    }

    public record SealVerificationResult(boolean valid, String reason) {
    }

    /**
     * Neutralizes OWASP spreadsheet formula / CSV injection payloads
     * ({@code =}, {@code +}, {@code -}, {@code @}, {@code \t}, {@code \r}, {@code \n}),
     * including formulas hidden behind leading spaces or tabs (e.g. {@code "  =HYPERLINK(...)"}).
     */
    public static String sanitizeCsvCell(Object rawValue) {
        String raw = rawValue == null ? "" : String.valueOf(rawValue);
        String normalized = raw.replace("\r\n", " ").replace('\r', ' ').replace('\n', ' ');

        int firstNonSpaceIdx = 0;
        while (firstNonSpaceIdx < normalized.length()) {
            char c = normalized.charAt(firstNonSpaceIdx);
            if (c == ' ' || c == '\t') {
                firstNonSpaceIdx++;
            } else {
                break;
            }
        }

        char firstRaw = normalized.isEmpty() ? '\0' : normalized.charAt(0);
        char firstTrimmed = firstNonSpaceIdx < normalized.length() ? normalized.charAt(firstNonSpaceIdx) : '\0';

        if (isFormulaTrigger(firstRaw) || isFormulaTrigger(firstTrimmed)) {
            normalized = "'" + normalized;
        }

        String escaped = normalized.replace("\"", "\"\"");
        boolean needsQuotes = escaped.indexOf('"') >= 0
                || escaped.indexOf(',') >= 0
                || escaped.indexOf('\t') >= 0
                || escaped.indexOf('\r') >= 0
                || escaped.indexOf('\n') >= 0
                || escaped.indexOf('\'') >= 0
                || escaped.startsWith(" ")
                || escaped.endsWith(" ");

        return needsQuotes ? "\"" + escaped + "\"" : escaped;
    }

    private static boolean isFormulaTrigger(char ch) {
        return ch == '=' || ch == '+' || ch == '-' || ch == '@' || ch == '\t';
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return HEX.formatHex(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable in JVM", e);
        }
    }

    private static String buildCanonicalSealInput(
            String sealVersion,
            String projectName,
            int scannedFileCount,
            String generatedAtIso,
            int findingCount,
            String csvSha256
    ) {
        return "{\"sealVersion\":\"" + escapeJson(sealVersion)
                + "\",\"projectName\":\"" + escapeJson(projectName)
                + "\",\"scannedFileCount\":" + scannedFileCount
                + ",\"generatedAtIso\":\"" + escapeJson(generatedAtIso)
                + "\",\"findingCount\":" + findingCount
                + ",\"csvSha256\":\"" + escapeJson(csvSha256)
                + "\"}";
    }

    private static String escapeJson(String value) {
        if (value == null) return "";
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    public static AuditCertificatePack generate(
            List<ScanFinding> findings,
            String projectName,
            int scannedFileCount,
            String generatedAtIso
    ) {
        return generate(findings, projectName, scannedFileCount, generatedAtIso, null, null);
    }

    /**
     * Generates an OWASP-hardened RFC-4180 CSV + SHA-256 (and optional Ed25519 signed) GDPR Art. 32 audit pack.
     *
     * @param ed25519PrivateKeyPkcs8 optional PKCS#8 DER bytes of an Ed25519 private key
     * @param ed25519PublicKeyX509   optional X.509 SPKI DER bytes of the paired Ed25519 public key
     */
    public static AuditCertificatePack generate(
            List<ScanFinding> findings,
            String projectName,
            int scannedFileCount,
            String generatedAtIso,
            byte[] ed25519PrivateKeyPkcs8,
            byte[] ed25519PublicKeyX509
    ) {
        String safeProject = (projectName == null || projectName.isBlank()) ? "project" : projectName.trim();
        String timestamp = (generatedAtIso == null || generatedAtIso.isBlank())
                ? Instant.now().toString()
                : generatedAtIso;

        Map<Severity, Integer> bySeverity = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            bySeverity.put(s, 0);
        }
        Map<FindingCategory, Integer> byCategory = new EnumMap<>(FindingCategory.class);
        for (FindingCategory c : FindingCategory.values()) {
            byCategory.put(c, 0);
        }

        StringBuilder csv = new StringBuilder();
        appendRow(csv, CSV_HEADERS);

        List<ScanFinding> safeFindings = findings == null ? List.of() : findings;
        for (ScanFinding f : safeFindings) {
            bySeverity.merge(f.severity(), 1, Integer::sum);
            byCategory.merge(f.category(), 1, Integer::sum);
            appendRow(csv, List.of(
                    f.id(),
                    f.findingHash(),
                    f.status(),
                    f.severity().name(),
                    f.category().name(),
                    f.ruleId().name(),
                    f.ruleName(),
                    f.relativePath(),
                    f.lineNumber(),
                    f.columnStart(),
                    f.maskedPreview(),
                    f.redactedContextPreview(),
                    f.redactionPlaceholder(),
                    f.remediationHint(),
                    f.detectedAtIso()
            ));
        }

        String csvContent = csv.toString();

        // Runtime Defense-in-Depth: block export if any raw plaintext PII or secret leaked into CSV
        PiiSecretDetector.assertZeroPlaintextPayload(csvContent);

        String csvSha256 = sha256Hex(csvContent);
        String canonicalInput = buildCanonicalSealInput(
                SEAL_VERSION,
                safeProject,
                scannedFileCount,
                timestamp,
                safeFindings.size(),
                csvSha256
        );
        String manifestSha256 = sha256Hex(canonicalInput);

        String signatureB64 = null;
        String publicKeyB64 = null;
        if (ed25519PrivateKeyPkcs8 != null && ed25519PrivateKeyPkcs8.length > 0) {
            try {
                KeyFactory kf = KeyFactory.getInstance("Ed25519");
                PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(ed25519PrivateKeyPkcs8));
                Signature signer = Signature.getInstance("Ed25519");
                signer.initSign(priv);
                signer.update(canonicalInput.getBytes(StandardCharsets.UTF_8));
                signatureB64 = Base64.getEncoder().encodeToString(signer.sign());
                if (ed25519PublicKeyX509 != null && ed25519PublicKeyX509.length > 0) {
                    publicKeyB64 = Base64.getEncoder().encodeToString(ed25519PublicKeyX509);
                }
            } catch (GeneralSecurityException e) {
                throw new IllegalArgumentException("Failed to sign audit seal with Ed25519 key", e);
            }
        }

        AuditSealMetadata seal = new AuditSealMetadata(
                SEAL_VERSION,
                safeProject,
                scannedFileCount,
                timestamp,
                safeFindings.size(),
                csvSha256,
                manifestSha256,
                signatureB64,
                publicKeyB64
        );

        String slug = safeProject.replaceAll("[^A-Za-z0-9_-]", "_");
        if (slug.length() > 32) {
            slug = slug.substring(0, 32);
        }
        if (slug.isEmpty()) {
            slug = "project";
        }
        String dateStamp = timestamp.length() >= 10 ? timestamp.substring(0, 10) : "report";
        String baseName = "zeroleak-jetbrains-gdpr-art32-" + slug + "-" + dateStamp;

        return new AuditCertificatePack(
                baseName + ".csv",
                baseName + ".seal.json",
                timestamp,
                safeFindings.size(),
                csvContent,
                seal,
                Map.copyOf(bySeverity),
                Map.copyOf(byCategory)
        );
    }

    /**
     * Verifies CSV SHA-256 digest, canonical manifest SHA-256 digest, and optional Ed25519 signature.
     */
    public static SealVerificationResult verifySeal(
            String csvContent,
            AuditSealMetadata seal,
            byte[] expectedEd25519PublicKeyX509
    ) {
        if (csvContent == null || seal == null) {
            return new SealVerificationResult(false, "Missing CSV content or seal metadata.");
        }

        String actualCsvSha256 = sha256Hex(csvContent);
        if (!actualCsvSha256.equals(seal.csvSha256())) {
            return new SealVerificationResult(false, "CSV SHA-256 mismatch — CSV content was modified.");
        }

        String canonicalInput = buildCanonicalSealInput(
                seal.sealVersion(),
                seal.projectName(),
                seal.scannedFileCount(),
                seal.generatedAtIso(),
                seal.findingCount(),
                seal.csvSha256()
        );
        String actualManifestSha256 = sha256Hex(canonicalInput);
        if (!actualManifestSha256.equals(seal.manifestSha256())) {
            return new SealVerificationResult(false, "Audit seal manifest SHA-256 mismatch.");
        }

        boolean hasSig = seal.ed25519SignatureBase64() != null && !seal.ed25519SignatureBase64().isEmpty();
        boolean expectsKey = expectedEd25519PublicKeyX509 != null && expectedEd25519PublicKeyX509.length > 0;
        if (hasSig || expectsKey) {
            if (!hasSig) {
                return new SealVerificationResult(false, "Missing Ed25519 signature.");
            }
            byte[] pubBytes = expectsKey
                    ? expectedEd25519PublicKeyX509
                    : (seal.ed25519PublicKeyBase64() != null
                    ? Base64.getDecoder().decode(seal.ed25519PublicKeyBase64())
                    : null);
            if (pubBytes == null || pubBytes.length == 0) {
                return new SealVerificationResult(false, "Missing Ed25519 public key.");
            }
            try {
                KeyFactory kf = KeyFactory.getInstance("Ed25519");
                PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(pubBytes));
                Signature verifier = Signature.getInstance("Ed25519");
                verifier.initVerify(pub);
                verifier.update(canonicalInput.getBytes(StandardCharsets.UTF_8));
                boolean ok = verifier.verify(Base64.getDecoder().decode(seal.ed25519SignatureBase64()));
                if (!ok) {
                    return new SealVerificationResult(false, "Ed25519 digital signature verification failed.");
                }
            } catch (GeneralSecurityException | IllegalArgumentException e) {
                return new SealVerificationResult(false, "Invalid Ed25519 key or signature format.");
            }
        }

        return new SealVerificationResult(true, "OK");
    }

    private static void appendRow(StringBuilder sb, List<?> cells) {
        for (int i = 0; i < cells.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(sanitizeCsvCell(cells.get(i)));
        }
        sb.append("\r\n");
    }
}
