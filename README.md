# ZeroLeak Secret & PII Guard Lite (JetBrains IDEs)

**100% Free · JetBrains 2024.2–2026.3+ Verified · 100% Local Zero-Egress · Zero Account Required**

`ZeroLeak Secret & PII Guard Lite` (`com.liebreichsoftware.zeroleak.lite`) is the free JetBrains Marketplace companion plugin for [ZeroLeak Secret & PII Guard Pro (#37129)](https://plugins.jetbrains.com/plugin/37129-zeroleak-secret--pii-guard). It runs 18 deterministic EU PII & cloud secret rules strictly inside your local JVM across IntelliJ IDEA, PyCharm, WebStorm, PhpStorm, GoLand, Rider, CLion, and Android Studio (`since-build 242`, verified on **2026.3+**).

## Features (100% Local JVM, Zero Network Egress)
- **EU & Global PII:** ISO 13616 IBAN (88 countries, Mod-97-10), German Steuer-ID (BZSt ISO/IEC 7064 Mod-11,10), Payment Cards (PCI IIN/BIN + Luhn), US SSN, EU Passports, Personal Emails, Phone Numbers.
- **Cloud & API Secrets:** Multi-line PEM/OpenSSH/PGP Private Keys, AWS Keys, Stripe Live Keys (`sk_live_`/`rk_live_`), GitHub Tokens (`ghp_`/`github_pat_`), OpenAI/Anthropic Keys, Slack Tokens, GCP/Firebase API Keys, DB URIs with passwords, JWTs, High-Entropy Bearer Tokens.
- **Live Editor Inspection + 1-Click `Alt+Enter` Redaction** (`[REDACTED:...]`).
- **Pre-Commit VCS Gate** inside the JetBrains Commit Tool Window.
- **Zero-Plaintext GDPR Art. 32 Audit CSV + SHA-256 Seal** (masked previews + HMAC-SHA256 fingerprints only).

## Lite (Free #37739) vs. Pro (#37129 — 30-Day Free Trial)
| Capability | Lite (`#37739`, Free) | Pro (`#37129`, `$29/yr` Ind · `$69/yr` Org) |
|---|---|---|
| 18 Local Secret & EU PII Rules + 1-Click Redact | Yes | Yes |
| Pre-Commit VCS Gate (`2024.2–2026.3+`) | Yes | Yes |
| SARIF 2.1.0 & JUnit XML Export (CI/GitHub Code Scanning) | — | **Yes** |
| Zero-Plaintext Project Baseline Diff (`new-vs-legacy`) | — | **Yes** |
| Full Team Audit CSV/JSON Report + SHA-256 Seal | Basic | **Full** |

**Need manager/procurement sign-off in 60 seconds?**
- [Printable A4 Approval Sheet & DE/EN Manager Email (#37129)](https://liebreichsoftware.com/de/jetbrains-xrechnung-freigabe/?plugin=zeroleak) — billed directly through your existing **JetBrains s.r.o.** account (zero new vendor onboarding).
- [60-Second First-Scan Quickstart](https://liebreichsoftware.com/docs/jetbrains/zeroleak/first-scan/) · [Zero-Egress Trust Center](https://liebreichsoftware.com/trust/) · [Free Browser AI-Agent Ticket Secret Checker](https://liebreichsoftware.com/tools/jira-ai-agent-secret-checker/)

## Install
1. **JetBrains Marketplace:** Search `ZeroLeak Secret & PII Guard Lite` inside **Settings → Plugins → Marketplace**.
2. **Manual Disk Install (GitHub Release):** Download the latest `.zip` from [Releases](https://github.com/Liebreich-Software/zeroleak-jetbrains-lite/releases) → **Settings → Plugins → ⚙️ → Install Plugin from Disk…**

## Upgrade & Enterprise Compliance Suite
- **Team & Enterprise IDE Seats:** [ZeroLeak Secret & PII Guard Pro on JetBrains Marketplace (#37129)](https://plugins.jetbrains.com/plugin/37129-zeroleak-secret--pii-guard)
- **Jira & Confluence Zero-Egress Scanners:** [ZeroLeak for Jira](https://marketplace.atlassian.com/apps/462330006/) · [ZeroLeak for Confluence](https://marketplace.atlassian.com/apps/4030963331/) (Free ≤10 users, *Runs on Atlassian*)
- **Full JetBrains Plugin Hub (7/7 Plugins):** [liebreichsoftware.com/apps/jetbrains/](https://liebreichsoftware.com/apps/jetbrains/) — direct German B2B service packages are quoted as final prices per § 19 UStG (Endpreise gemäß § 19 UStG, keine Umsatzsteuer ausgewiesen).

## Build & Verify
```bash
python3 scripts/verify_zero_egress.py
python3 scripts/verify_plugin_integrity.py
gradle test buildPlugin
```
