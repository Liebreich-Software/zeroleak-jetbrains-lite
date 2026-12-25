package com.liebreichsoftware.zeroleak.intellij;

/**
 * Free 0-MoR Lite edition: no Marketplace license descriptor, no account, and
 * zero network calls — local Secret &amp; EU PII inspection is unconditionally enabled.
 */
public final class MarketplaceLicenseGuard {

    public enum LicenseState {
        LICENSED
    }

    private MarketplaceLicenseGuard() {
    }

    public static LicenseState inspectLocalLicenseState() {
        return LicenseState.LICENSED;
    }

    public static boolean isExecutionPermitted() {
        return true;
    }
}
