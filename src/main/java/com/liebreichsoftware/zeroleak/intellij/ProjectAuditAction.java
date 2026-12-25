package com.liebreichsoftware.zeroleak.intellij;

import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.application.ReadAction;
import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.progress.Task;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.roots.ProjectFileIndex;
import com.intellij.openapi.ui.Messages;
import com.intellij.openapi.vfs.VfsUtilCore;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.openapi.wm.ToolWindow;
import com.intellij.openapi.wm.ToolWindowManager;
import com.liebreichsoftware.zeroleak.domain.AllowlistConfig;
import com.liebreichsoftware.zeroleak.domain.AuditCertificateGenerator;
import com.liebreichsoftware.zeroleak.domain.PiiSecretDetector;
import com.liebreichsoftware.zeroleak.domain.ScanFinding;
import com.liebreichsoftware.zeroleak.domain.Severity;
import org.jetbrains.annotations.NotNull;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Project-wide local Zero-Egress audit action.
 * Scans all eligible project files locally, updates the ZeroLeak Guard Tool Window,
 * and exports an OWASP-hardened RFC-4180 CSV + SHA-256 GDPR Art. 32 compliance seal.
 */
public final class ProjectAuditAction extends AnAction implements DumbAware {

    @Override
    public @NotNull ActionUpdateThread getActionUpdateThread() {
        return ActionUpdateThread.BGT;
    }

    @Override
    public void update(@NotNull AnActionEvent e) {
        e.getPresentation().setEnabledAndVisible(e.getProject() != null);
    }

    @Override
    public void actionPerformed(@NotNull AnActionEvent e) {
        Project project = e.getProject();
        if (project == null) {
            return;
        }
        runProjectAudit(project);
    }

    public static void runProjectAudit(@NotNull Project project) {
        if (!MarketplaceLicenseGuard.isExecutionPermitted()) {
            Messages.showWarningDialog(
                    project,
                    "A valid JetBrains Marketplace license (or 30-day free trial) for ZeroLeak Secret & PII Guard is required.",
                    "ZeroLeak License Required"
            );
            return;
        }

        new Task.Backgroundable(project, "ZeroLeak Lite: Running Local GDPR Art. 32 Project Audit", true) {
            @Override
            public void run(@NotNull ProgressIndicator indicator) {
                indicator.setIndeterminate(false);
                indicator.setText("Collecting project files...");

                String basePath = project.getBasePath();
                List<VirtualFile> candidates = ReadAction.nonBlocking(() -> {
                    List<VirtualFile> found = new ArrayList<>();
                    ProjectFileIndex.getInstance(project).iterateContent(vFile -> {
                        if (indicator.isCanceled()) {
                            return false;
                        }
                        if (!vFile.isDirectory()) {
                            String rel = toRelativePath(basePath, vFile);
                            if (ZeroLeakFileFilter.isScannable(rel, vFile.getLength(), vFile.getFileType().isBinary())) {
                                found.add(vFile);
                            }
                        }
                        return true;
                    });
                    return found;
                }).expireWith(project).executeSynchronously();
                if (candidates == null) {
                    return;
                }

                String salt = ZeroLeakAuditService.getInstance(project).getProjectSalt();
                String nowIso = Instant.now().toString();
                List<ScanFinding> allFindings = new ArrayList<>();
                int scannedCount = 0;

                for (int i = 0; i < candidates.size(); i++) {
                    if (indicator.isCanceled()) {
                        return;
                    }
                    VirtualFile vFile = candidates.get(i);
                    String relPath = toRelativePath(basePath, vFile);
                    indicator.setFraction((double) (i + 1) / Math.max(1, candidates.size()));
                    indicator.setText2("Scanning " + relPath);

                    String content = ReadAction.nonBlocking(() -> {
                        if (!vFile.isValid()) {
                            return null;
                        }
                        try {
                            return VfsUtilCore.loadText(vFile);
                        } catch (IOException ex) {
                            return null;
                        }
                    }).expireWith(project).executeSynchronously();
                    if (content == null || content.isBlank()) {
                        continue;
                    }
                    scannedCount++;
                    allFindings.addAll(PiiSecretDetector.scanFileText(
                            relPath,
                            content,
                            salt,
                            AllowlistConfig.EMPTY,
                            nowIso
                    ));
                }

                AuditCertificateGenerator.AuditCertificatePack pack = AuditCertificateGenerator.generate(
                        allFindings,
                        project.getName(),
                        scannedCount,
                        nowIso
                );

                String csvOutputPath = "";
                String sealOutputPath = "";
                String writeError = null;
                if (basePath != null && !basePath.isBlank()) {
                    try {
                        Path reportsDir = Path.of(basePath, "zeroleak-reports");
                        Files.createDirectories(reportsDir);
                        Path csvPath = reportsDir.resolve(pack.csvFilename());
                        Path sealPath = reportsDir.resolve(pack.sealFilename());
                        Files.writeString(csvPath, pack.csvContent(), StandardCharsets.UTF_8);
                        Files.writeString(sealPath, pack.seal().toJson(), StandardCharsets.UTF_8);
                        csvOutputPath = csvPath.toString();
                        sealOutputPath = sealPath.toString();
                    } catch (IOException ex) {
                        writeError = ex.getMessage();
                    }
                }

                ZeroLeakAuditService.AuditSnapshot snapshot = new ZeroLeakAuditService.AuditSnapshot(
                        List.copyOf(allFindings),
                        scannedCount,
                        nowIso,
                        csvOutputPath,
                        pack.seal().manifestSha256()
                );
                ZeroLeakAuditService.getInstance(project).publishSnapshot(snapshot);

                final int finalScanned = scannedCount;
                final String finalCsvPath = csvOutputPath;
                final String finalSealPath = sealOutputPath;
                final String finalWriteError = writeError;
                final int criticalCount = pack.bySeverity().getOrDefault(Severity.CRITICAL, 0);
                final int highCount = pack.bySeverity().getOrDefault(Severity.HIGH, 0);
                final int mediumCount = pack.bySeverity().getOrDefault(Severity.MEDIUM, 0);

                ApplicationManager.getApplication().invokeLater(() -> {
                    ToolWindow toolWindow = ToolWindowManager.getInstance(project).getToolWindow("ZeroLeak Guard Lite");
                    if (toolWindow != null) {
                        toolWindow.show(null);
                    }

                    StringBuilder summary = new StringBuilder();
                    summary.append("ZeroLeak Lite Local Audit Complete (Free · 100% Zero-Egress)\n\n");
                    summary.append("Scanned files: ").append(finalScanned).append('\n');
                    summary.append("Total findings: ").append(allFindings.size())
                            .append(" (Critical: ").append(criticalCount)
                            .append(", High: ").append(highCount)
                            .append(", Medium: ").append(mediumCount).append(")\n");
                    summary.append("Plaintext persisted: NO (masked previews & HMAC-SHA256 hashes only)\n");
                    summary.append("CSV SHA-256: ").append(pack.seal().csvSha256()).append('\n');
                    summary.append("Seal Manifest SHA-256: ").append(pack.seal().manifestSha256()).append('\n');
                    if (finalWriteError != null) {
                        summary.append("\nReport write warning: ").append(finalWriteError);
                    } else if (!finalCsvPath.isEmpty()) {
                        summary.append("\nGDPR Art. 32 CSV: ").append(finalCsvPath);
                        summary.append("\nAudit Seal JSON: ").append(finalSealPath);
                    }

                    Messages.showInfoMessage(project, summary.toString(), "ZeroLeak Lite Project Audit Summary");
                });
            }
        }.queue();
    }

    static String toRelativePath(String basePath, VirtualFile vFile) {
        String fullPath = vFile.getPath();
        if (basePath != null && fullPath.startsWith(basePath)) {
            String rel = fullPath.substring(basePath.length());
            if (rel.startsWith("/") || rel.startsWith("\\")) {
                return rel.substring(1);
            }
            return rel;
        }
        return vFile.getName();
    }
}
