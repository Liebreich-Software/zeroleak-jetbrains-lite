package com.liebreichsoftware.zeroleak.domain;

/**
 * Public zero-plaintext finding representation safe for UI Tool Windows, logs, and GDPR Art. 32 CSV exports.
 */
public record ScanFinding(
        String id,
        String findingHash,
        String status,
        Severity severity,
        FindingCategory category,
        RuleId ruleId,
        String ruleName,
        String relativePath,
        int lineNumber,
        int columnStart,
        String maskedPreview,
        String redactedContextPreview,
        String redactionPlaceholder,
        String remediationHint,
        String detectedAtIso
) {
}
