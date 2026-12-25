package com.liebreichsoftware.zeroleak.intellij;

import com.intellij.openapi.components.Service;
import com.intellij.openapi.project.Project;
import com.liebreichsoftware.zeroleak.domain.PiiSecretDetector;
import com.liebreichsoftware.zeroleak.domain.ScanFinding;
import org.jetbrains.annotations.NotNull;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Project-scoped zero-plaintext state holder for ZeroLeak Secret &amp; PII Guard.
 * Stores only masked findings, counts, report paths, and an in-memory per-session HMAC salt.
 */
@Service(Service.Level.PROJECT)
public final class ZeroLeakAuditService {

    public record AuditSnapshot(
            List<ScanFinding> findings,
            int scannedFileCount,
            String generatedAtIso,
            String csvOutputPath,
            String sealSha256
    ) {
        public static final AuditSnapshot EMPTY = new AuditSnapshot(List.of(), 0, "", "", "");
    }

    private final String projectSalt;
    private final AtomicReference<AuditSnapshot> latestSnapshot = new AtomicReference<>(AuditSnapshot.EMPTY);
    private final List<Consumer<AuditSnapshot>> listeners = new CopyOnWriteArrayList<>();

    public ZeroLeakAuditService(@NotNull Project project) {
        this.projectSalt = PiiSecretDetector.generateProjectSalt();
    }

    public static ZeroLeakAuditService getInstance(@NotNull Project project) {
        return project.getService(ZeroLeakAuditService.class);
    }

    public String getProjectSalt() {
        return projectSalt;
    }

    public AuditSnapshot getLatestSnapshot() {
        return latestSnapshot.get();
    }

    public void publishSnapshot(@NotNull AuditSnapshot snapshot) {
        latestSnapshot.set(snapshot);
        for (Consumer<AuditSnapshot> listener : listeners) {
            listener.accept(snapshot);
        }
    }

    public void addListener(@NotNull Consumer<AuditSnapshot> listener) {
        listeners.add(listener);
    }
}
