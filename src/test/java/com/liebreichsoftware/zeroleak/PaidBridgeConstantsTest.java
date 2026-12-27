package com.liebreichsoftware.zeroleak;

import com.liebreichsoftware.zeroleak.intellij.ZeroLeakToolWindowFactory;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PaidBridgeConstantsTest {

    @Test
    void zeroLeakLiteBridgeUrlsAreHttpsAttributed() {
        String nis2 = ZeroLeakToolWindowFactory.NIS2_AUDIT_199_URL;
        String qf = ZeroLeakToolWindowFactory.QUICK_FIX_39_URL;
        assertTrue(nis2.startsWith("https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=nis2-199"));
        assertTrue(nis2.contains("src=jb-zl-lite"));
        assertTrue(qf.startsWith("https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=quick-fix-39"));
        assertTrue(qf.contains("src=jb-zl-lite"));
        assertFalse(nis2.contains("fixpaket-48h.html"));
        assertFalse(qf.contains("fixpaket-48h.html"));
    }
}
