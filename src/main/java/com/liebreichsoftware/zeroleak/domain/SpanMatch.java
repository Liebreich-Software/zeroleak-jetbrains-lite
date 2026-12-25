package com.liebreichsoftware.zeroleak.domain;

/**
 * Internal-only match span carrying character offsets in source text for live editor
 * highlighting and deterministic in-place redaction.
 * <p>
 * NEVER serialize raw plaintext values; this record itself carries only masked previews
 * and salted HMAC-SHA256 fingerprints.
 */
public record SpanMatch(
        RuleId ruleId,
        String ruleName,
        FindingCategory category,
        Severity severity,
        String remediationHint,
        String redactionPlaceholder,
        int priority,
        int absStart,
        int absEnd,
        int lineNumber,
        int columnStart,
        String maskedPreview,
        String redactedContextPreview,
        String findingHash
) {
}
