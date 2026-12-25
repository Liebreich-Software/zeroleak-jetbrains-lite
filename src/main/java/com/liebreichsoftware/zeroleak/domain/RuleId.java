package com.liebreichsoftware.zeroleak.domain;

/**
 * Complete registry of all 18 deterministic ZeroLeak detection rules.
 * Exact parity with ZeroLeak core specification (11 Secret rules + 7 EU/Global PII rules).
 */
public enum RuleId {
    SECRET_PRIVATE_KEY(
            "PEM / OpenSSH Private Key",
            FindingCategory.SECRET,
            Severity.CRITICAL,
            100,
            "[REDACTED:PRIVATE_KEY]",
            "Revoke and rotate this private key immediately and remove it from source control."
    ),
    SECRET_AWS_ACCESS_KEY(
            "AWS Access Key ID",
            FindingCategory.SECRET,
            Severity.CRITICAL,
            95,
            "[REDACTED:AWS_KEY]",
            "Deactivate this IAM Access Key in AWS IAM immediately and audit CloudTrail."
    ),
    SECRET_AWS_SECRET_KEY(
            "AWS Secret Access Key",
            FindingCategory.SECRET,
            Severity.CRITICAL,
            92,
            "[REDACTED:AWS_SECRET]",
            "Rotate the paired AWS IAM credentials immediately and store secrets in AWS Secrets Manager."
    ),
    SECRET_STRIPE_LIVE_KEY(
            "Stripe Live Secret / Restricted Key",
            FindingCategory.SECRET,
            Severity.CRITICAL,
            95,
            "[REDACTED:STRIPE_KEY]",
            "Roll this live Stripe key immediately in Stripe Dashboard -> Developers -> API Keys."
    ),
    SECRET_GITHUB_TOKEN(
            "GitHub Personal / App Access Token",
            FindingCategory.SECRET,
            Severity.CRITICAL,
            95,
            "[REDACTED:GITHUB_TOKEN]",
            "Revoke this token under GitHub Settings -> Developer Settings -> Personal Access Tokens."
    ),
    SECRET_OPENAI_KEY(
            "OpenAI API Key",
            FindingCategory.SECRET,
            Severity.CRITICAL,
            94,
            "[REDACTED:OPENAI_KEY]",
            "Revoke this OpenAI API key in platform.openai.com -> API Keys and rotate immediately."
    ),
    SECRET_SLACK_TOKEN(
            "Slack Bot / User / App Token",
            FindingCategory.SECRET,
            Severity.HIGH,
            90,
            "[REDACTED:SLACK_TOKEN]",
            "Revoke this Slack token in Slack App Management -> OAuth & Permissions."
    ),
    SECRET_GCP_API_KEY(
            "Google Cloud / Firebase API Key",
            FindingCategory.SECRET,
            Severity.HIGH,
            90,
            "[REDACTED:GCP_KEY]",
            "Restrict or regenerate this Google Cloud API key in GCP Console -> APIs & Services -> Credentials."
    ),
    SECRET_DB_CONNECTION_URI(
            "Database / Broker Connection URI with Embedded Password",
            FindingCategory.SECRET,
            Severity.CRITICAL,
            92,
            "[REDACTED:DB_URI]",
            "Rotate database credentials immediately and inject connection strings via environment variables or a secrets manager."
    ),
    SECRET_JWT(
            "JSON Web Token (JWT)",
            FindingCategory.SECRET,
            Severity.HIGH,
            88,
            "[REDACTED:JWT]",
            "Invalidate long-lived JWT signing keys and remove hardcoded bearer tokens from source files."
    ),
    SECRET_HIGH_ENTROPY_BEARER(
            "High-Entropy Bearer Token / API Secret",
            FindingCategory.SECRET,
            Severity.HIGH,
            75,
            "[REDACTED:API_SECRET]",
            "Rotate the exposed bearer/API credential and load tokens from an enterprise secrets vault."
    ),
    PII_IBAN(
            "International Bank Account Number (IBAN — ISO 13616 Mod-97)",
            FindingCategory.PII,
            Severity.HIGH,
            85,
            "[REDACTED:IBAN]",
            "Redact bank account details from source/data files to satisfy GDPR Art. 5 and Art. 32."
    ),
    PII_CREDIT_CARD(
            "Payment Card Number (Luhn + IIN/BIN Verified)",
            FindingCategory.PII,
            Severity.CRITICAL,
            90,
            "[REDACTED:CREDIT_CARD]",
            "PCI-DSS violation risk: redact payment card numbers from code, fixtures, and config files immediately."
    ),
    PII_DE_STEUER_ID(
            "German Tax ID (Steuer-ID — ISO 7064 Mod-11,10)",
            FindingCategory.PII,
            Severity.HIGH,
            82,
            "[REDACTED:DE_STEUER_ID]",
            "Redact German Steuer-ID (IdNr) to comply with GDPR Art. 5/Art. 32 data minimization."
    ),
    PII_US_SSN(
            "US Social Security Number (SSA Validated)",
            FindingCategory.PII,
            Severity.CRITICAL,
            86,
            "[REDACTED:US_SSN]",
            "Redact US SSN immediately; SSNs belong strictly in encrypted identity/HR systems."
    ),
    PII_EU_PASSPORT(
            "EU National Passport Number (Context-Verified)",
            FindingCategory.PII,
            Severity.HIGH,
            80,
            "[REDACTED:EU_PASSPORT]",
            "Redact passport numbers from repositories and test dumps to satisfy GDPR Art. 32."
    ),
    PII_EMAIL(
            "Personal / Customer Email Address",
            FindingCategory.PII,
            Severity.MEDIUM,
            60,
            "[REDACTED:EMAIL]",
            "Redact personal/customer email addresses or add internal corporate domains to the ZeroLeak allowlist."
    ),
    PII_PHONE(
            "Personal Phone Number (EU/DE/US Context-Verified)",
            FindingCategory.PII,
            Severity.MEDIUM,
            55,
            "[REDACTED:PHONE]",
            "Redact personal phone numbers from source and data files to reduce GDPR Art. 17 exposure."
    );

    private final String displayName;
    private final FindingCategory category;
    private final Severity severity;
    private final int priority;
    private final String redactionPlaceholder;
    private final String remediationHint;

    RuleId(
            String displayName,
            FindingCategory category,
            Severity severity,
            int priority,
            String redactionPlaceholder,
            String remediationHint
    ) {
        this.displayName = displayName;
        this.category = category;
        this.severity = severity;
        this.priority = priority;
        this.redactionPlaceholder = redactionPlaceholder;
        this.remediationHint = remediationHint;
    }

    public String displayName() {
        return displayName;
    }

    public FindingCategory category() {
        return category;
    }

    public Severity severity() {
        return severity;
    }

    public int priority() {
        return priority;
    }

    public String redactionPlaceholder() {
        return redactionPlaceholder;
    }

    public String remediationHint() {
        return remediationHint;
    }
}
