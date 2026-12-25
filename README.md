# ZeroLeak Secret & PII Guard Lite (JetBrains IDEs)

**100% Free · 100% Local Zero-Egress · Zero Account Required**

`ZeroLeak Secret & PII Guard Lite` (`com.liebreichsoftware.zeroleak.lite`) is the free JetBrains Marketplace companion plugin for [ZeroLeak Secret & PII Guard Pro](https://plugins.jetbrains.com/plugin/37129-zeroleak-secret--pii-guard). It runs 18 deterministic EU PII & cloud secret rules strictly inside your local JVM across IntelliJ IDEA, PyCharm, WebStorm, PhpStorm, GoLand, Rider, CLion, and Android Studio (`since-build 242`, compatible with `2026.x+`).

## Features (100% Local JVM, Zero Network Egress)
- **EU & Global PII:** ISO 13616 IBAN (88 countries, Mod-97-10), German Steuer-ID (BZSt ISO/IEC 7064 Mod-11,10), Payment Cards (PCI IIN/BIN + Luhn), US SSN, EU Passports, Personal Emails, Phone Numbers.
- **Cloud & API Secrets:** Multi-line PEM/OpenSSH/PGP Private Keys, AWS Keys, Stripe Live Keys (`sk_live_`/`rk_live_`), GitHub Tokens (`ghp_`/`github_pat_`), OpenAI Keys, Slack Tokens, GCP/Firebase API Keys, DB URIs with passwords, JWTs, High-Entropy Bearer Tokens.
- **Live Editor Inspection + 1-Click `Alt+Enter` Redaction** (`[REDACTED:...]`).
- **Pre-Commit VCS Gate** inside the JetBrains Commit Tool Window.
- **Zero-Plaintext GDPR Art. 32 Audit CSV + SHA-256 Seal** (masked previews + HMAC-SHA256 fingerprints only).

## Install
1. **JetBrains Marketplace:** Search `ZeroLeak Secret & PII Guard Lite` inside **Settings → Plugins → Marketplace**.
2. **Manual Disk Install (GitHub Release):** Download `zeroleak-jetbrains-lite-1.0.0.zip` from [Releases](https://github.com/Liebreich-Software/zeroleak-jetbrains-lite/releases) → **Settings → Plugins → ⚙️ → Install Plugin from Disk…**

## Upgrade & Enterprise Compliance Suite
- **Team & Enterprise IDE Seats:** [ZeroLeak Secret & PII Guard Pro on JetBrains Marketplace (#37129)](https://plugins.jetbrains.com/plugin/37129-zeroleak-secret--pii-guard)
- **Full EU Compliance Suite (Web & CI):** [liebreichsoftware.com/apps](https://liebreichsoftware.com/apps/#jetbrains-marketplace) — all German B2B service packages are quoted as final prices per § 19 UStG (Endpreise gemäß § 19 UStG, keine Umsatzsteuer ausgewiesen).

## Build & Verify
```bash
python3 scripts/verify_zero_egress.py
python3 scripts/verify_plugin_integrity.py
gradle test buildPlugin
```
