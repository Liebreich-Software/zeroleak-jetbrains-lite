package com.liebreichsoftware.zeroleak.domain;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Immutable allowlist configuration for suppressing approved corporate domains,
 * disabled rules, or explicitly acknowledged finding hashes.
 */
public record AllowlistConfig(
        Set<RuleId> disabledRules,
        Set<String> ignoredEmailDomains,
        Set<String> ignoredFindingHashes
) {
    public static final AllowlistConfig EMPTY = new AllowlistConfig(
            Collections.emptySet(),
            Collections.emptySet(),
            Collections.emptySet()
    );

    public AllowlistConfig {
        disabledRules = disabledRules == null
                ? Collections.emptySet()
                : Collections.unmodifiableSet(new LinkedHashSet<>(disabledRules));

        if (ignoredEmailDomains == null) {
            ignoredEmailDomains = Collections.emptySet();
        } else {
            Set<String> normalized = new LinkedHashSet<>();
            for (String d : ignoredEmailDomains) {
                if (d != null && !d.isBlank()) {
                    normalized.add(d.trim().toLowerCase(Locale.ROOT));
                }
            }
            ignoredEmailDomains = Collections.unmodifiableSet(normalized);
        }

        ignoredFindingHashes = ignoredFindingHashes == null
                ? Collections.emptySet()
                : Collections.unmodifiableSet(new LinkedHashSet<>(ignoredFindingHashes));
    }
}
