package com.liebreichsoftware.zeroleak.domain;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

/**
 * Deterministic in-place redaction engine for ZeroLeak JetBrains Guard.
 * <p>
 * Replaces verified PII &amp; secret spans back-to-front using exact character offsets
 * so surrounding source code, quotes, indentation, German umlauts/Unicode,
 * and non-PII numbers remain 100% intact.
 * <p>
 * Output action records contain ZERO plaintext PII or secrets.
 */
public final class RedactionEngine {

    private RedactionEngine() {
    }

    public record RedactionActionRecord(
            String findingHash,
            RuleId ruleId,
            Severity severity,
            String maskedPreview,
            String placeholder,
            int lineNumber,
            int columnStart
    ) {
    }

    public record RedactionResult(
            boolean changed,
            String redactedText,
            int redactionCount,
            List<RedactionActionRecord> actions
    ) {
    }

    public static RedactionResult redactText(
            String rawText,
            String projectSalt,
            AllowlistConfig allowlist,
            Set<RuleId> onlyRuleIds
    ) {
        if (rawText == null || rawText.isBlank()) {
            return new RedactionResult(false, rawText == null ? "" : rawText, 0, List.of());
        }

        List<SpanMatch> allSpans = PiiSecretDetector.scanText(rawText, projectSalt, allowlist);
        List<SpanMatch> targetSpans = (onlyRuleIds == null || onlyRuleIds.isEmpty())
                ? allSpans
                : allSpans.stream().filter(s -> onlyRuleIds.contains(s.ruleId())).toList();

        if (targetSpans.isEmpty()) {
            return new RedactionResult(false, rawText, 0, List.of());
        }

        // Replace back-to-front so earlier offsets never shift
        List<SpanMatch> descending = new ArrayList<>(targetSpans);
        descending.sort(Comparator.comparingInt(SpanMatch::absStart).reversed());

        StringBuilder sb = new StringBuilder(rawText);
        for (SpanMatch span : descending) {
            sb.replace(span.absStart(), span.absEnd(), span.redactionPlaceholder());
        }

        String redacted = sb.toString();
        List<RedactionActionRecord> actions = new ArrayList<>(targetSpans.size());
        for (SpanMatch span : targetSpans) {
            actions.add(new RedactionActionRecord(
                    span.findingHash(),
                    span.ruleId(),
                    span.severity(),
                    span.maskedPreview(),
                    span.redactionPlaceholder(),
                    span.lineNumber(),
                    span.columnStart()
            ));
        }

        return new RedactionResult(!redacted.equals(rawText), redacted, actions.size(), List.copyOf(actions));
    }

    /**
     * Convenience overload redacting a single exact span inside {@code rawText}.
     */
    public static String redactSingleSpan(String rawText, int absStart, int absEnd, String placeholder) {
        if (rawText == null || absStart < 0 || absEnd > rawText.length() || absStart > absEnd) {
            throw new IllegalArgumentException("Invalid redaction span [" + absStart + ", " + absEnd + ")");
        }
        return rawText.substring(0, absStart) + placeholder + rawText.substring(absEnd);
    }
}
