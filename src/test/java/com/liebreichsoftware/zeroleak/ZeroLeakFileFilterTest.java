package com.liebreichsoftware.zeroleak;

import com.liebreichsoftware.zeroleak.intellij.ZeroLeakFileFilter;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ZeroLeakFileFilterTest {

    @Test
    void acceptsAllMajorCodeConfigAndDataFileTypes() {
        String[] allowed = {
                "src/main/java/App.java",
                "src/main/kotlin/Service.kt",
                "backend/api.py",
                "frontend/client.ts",
                "cmd/server/main.go",
                "app/index.php",
                "src/Program.cs",
                "native/engine.cpp",
                ".env",
                ".env.production",
                "config/application.yml",
                "config/settings.json",
                "db/migrations/001_seed.sql",
                "exports/customers.csv",
                "docs/runbook.md",
                "src/main/resources/config.xml",
                "Dockerfile"
        };
        for (String path : allowed) {
            assertTrue(ZeroLeakFileFilter.isScannable(path, 1024, false), "Expected scannable: " + path);
        }
    }

    @Test
    void rejectsIgnoredDirectories() {
        assertFalse(ZeroLeakFileFilter.isScannable(".git/config", 512, false));
        assertFalse(ZeroLeakFileFilter.isScannable("node_modules/pkg/index.js", 512, false));
        assertFalse(ZeroLeakFileFilter.isScannable("build/generated/App.java", 512, false));
        assertFalse(ZeroLeakFileFilter.isScannable("target/classes/App.java", 512, false));
        assertFalse(ZeroLeakFileFilter.isScannable(".idea/workspace.xml", 512, false));
        assertFalse(ZeroLeakFileFilter.isScannable("zeroleak-reports/report.csv", 512, false));
    }

    @Test
    void rejectsBinaryFilesAndBinaryExtensions() {
        assertFalse(ZeroLeakFileFilter.isScannable("src/App.java", 100, true));
        assertFalse(ZeroLeakFileFilter.isScannable("assets/logo.png", 100, false));
        assertFalse(ZeroLeakFileFilter.isScannable("lib/sdk.jar", 100, false));
        assertFalse(ZeroLeakFileFilter.isScannable("docs/manual.pdf", 100, false));
    }

    @Test
    void rejectsPackageLockfiles() {
        assertFalse(ZeroLeakFileFilter.isScannable("package-lock.json", 4096, false));
        assertFalse(ZeroLeakFileFilter.isScannable("pnpm-lock.yaml", 4096, false));
        assertFalse(ZeroLeakFileFilter.isScannable("yarn.lock", 4096, false));
    }

    @Test
    void rejectsEmptyAndOversizedFiles() {
        assertFalse(ZeroLeakFileFilter.isScannable("src/Empty.java", 0, false));
        assertFalse(ZeroLeakFileFilter.isScannable("data/huge.csv", ZeroLeakFileFilter.MAX_SCANNABLE_BYTES + 1, false));
        assertTrue(ZeroLeakFileFilter.isScannable("data/exact.csv", ZeroLeakFileFilter.MAX_SCANNABLE_BYTES, false));
    }

    @Test
    void rejectsZeroLeakOwnExportedReports() {
        assertFalse(ZeroLeakFileFilter.isScannable(
                "zeroleak-jetbrains-gdpr-art32-demo-2026-12-01.csv", 2048, false));
        assertFalse(ZeroLeakFileFilter.isScannable(
                "zeroleak-jetbrains-gdpr-art32-demo-2026-12-01.seal.json", 512, false));
    }
}
