package com.liebreichsoftware.zeroleak.intellij;

import com.intellij.openapi.application.ReadAction;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import com.intellij.openapi.vcs.CheckinProjectPanel;
import com.intellij.openapi.vcs.changes.CommitContext;
import com.intellij.openapi.vcs.checkin.CheckinHandler;
import com.intellij.openapi.vcs.checkin.CheckinHandlerFactory;
import com.intellij.openapi.vcs.ui.RefreshableOnComponent;
import com.intellij.openapi.vfs.VfsUtilCore;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.ui.components.JBCheckBox;
import com.liebreichsoftware.zeroleak.domain.AllowlistConfig;
import com.liebreichsoftware.zeroleak.domain.PiiSecretDetector;
import com.liebreichsoftware.zeroleak.domain.ScanFinding;
import com.liebreichsoftware.zeroleak.domain.Severity;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import javax.swing.JComponent;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Pre-Commit Secret &amp; EU PII Gate integrated directly into the JetBrains Commit Tool Window.
 * Catches CRITICAL and HIGH severity leaks before they ever enter Git history — 100% locally.
 */
public final class ZeroLeakCheckinHandlerFactory extends CheckinHandlerFactory {

    @Override
    public @NotNull CheckinHandler createHandler(
            @NotNull CheckinProjectPanel panel,
            @NotNull CommitContext commitContext
    ) {
        return new ZeroLeakCheckinHandler(panel);
    }

    private static final class ZeroLeakCheckinHandler extends CheckinHandler {
        private final CheckinProjectPanel panel;
        private boolean enabled = true;

        private ZeroLeakCheckinHandler(CheckinProjectPanel panel) {
            this.panel = panel;
        }

        @Override
        public @Nullable RefreshableOnComponent getBeforeCheckinConfigurationPanel() {
            JBCheckBox checkBox = new JBCheckBox(
                    "Scan staged files with ZeroLeak Secret & PII Guard Lite (Free · Zero-Egress)",
                    enabled
            );
            return new RefreshableOnComponent() {
                @Override
                public JComponent getComponent() {
                    return checkBox;
                }

                @Override
                public void saveState() {
                    enabled = checkBox.isSelected();
                }

                @Override
                public void restoreState() {
                    checkBox.setSelected(enabled);
                }
            };
        }

        @Override
        public ReturnResult beforeCheckin() {
            if (!enabled || !MarketplaceLicenseGuard.isExecutionPermitted()) {
                return ReturnResult.COMMIT;
            }

            Project project = panel.getProject();
            String basePath = project.getBasePath();
            String salt = ZeroLeakAuditService.getInstance(project).getProjectSalt();
            String nowIso = Instant.now().toString();
            Collection<VirtualFile> files = panel.getVirtualFiles();

            List<ScanFinding> blockingFindings = new ArrayList<>();
            for (VirtualFile vFile : files) {
                if (vFile == null || vFile.isDirectory() || !vFile.isValid()) {
                    continue;
                }
                String relPath = ProjectAuditAction.toRelativePath(basePath, vFile);
                if (!ZeroLeakFileFilter.isScannable(relPath, vFile.getLength(), vFile.getFileType().isBinary())) {
                    continue;
                }

                String content = ReadAction.compute(() -> {
                    try {
                        return VfsUtilCore.loadText(vFile);
                    } catch (IOException ex) {
                        return null;
                    }
                });
                if (content == null || content.isBlank()) {
                    continue;
                }

                List<ScanFinding> hits = PiiSecretDetector.scanFileText(
                        relPath,
                        content,
                        salt,
                        AllowlistConfig.EMPTY,
                        nowIso
                );
                for (ScanFinding f : hits) {
                    if (f.severity() == Severity.CRITICAL || f.severity() == Severity.HIGH) {
                        blockingFindings.add(f);
                    }
                }
            }

            if (blockingFindings.isEmpty()) {
                return ReturnResult.COMMIT;
            }

            StringBuilder message = new StringBuilder();
            message.append("ZeroLeak detected ")
                    .append(blockingFindings.size())
                    .append(" HIGH/CRITICAL secret or EU PII exposure(s) in files selected for commit:\n\n");

            int previewLimit = Math.min(10, blockingFindings.size());
            for (int i = 0; i < previewLimit; i++) {
                ScanFinding f = blockingFindings.get(i);
                message.append("- [").append(f.severity().name()).append("] ")
                        .append(f.relativePath()).append(':').append(f.lineNumber())
                        .append(" — ").append(f.ruleName())
                        .append(" (").append(f.maskedPreview()).append(")\n");
            }
            if (blockingFindings.size() > previewLimit) {
                message.append("... and ").append(blockingFindings.size() - previewLimit).append(" more finding(s).\n");
            }
            message.append("\nCancel commit to redact with Alt+Enter Quick-Fix?");

            int choice = Messages.showYesNoDialog(
                    project,
                    message.toString(),
                    "ZeroLeak Lite Pre-Commit Secret & PII Guard",
                    "Cancel Commit (Recommended)",
                    "Commit Anyway",
                    Messages.getWarningIcon()
            );
            return (choice == Messages.YES) ? ReturnResult.CANCEL : ReturnResult.COMMIT;
        }
    }
}
