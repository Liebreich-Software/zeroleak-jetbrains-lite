package com.liebreichsoftware.zeroleak.intellij;

import com.intellij.codeInspection.LocalInspectionTool;
import com.intellij.codeInspection.ProblemHighlightType;
import com.intellij.codeInspection.ProblemsHolder;
import com.intellij.openapi.project.DumbAware;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.util.TextRange;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.psi.PsiElementVisitor;
import com.intellij.psi.PsiFile;
import com.liebreichsoftware.zeroleak.domain.AllowlistConfig;
import com.liebreichsoftware.zeroleak.domain.PiiSecretDetector;
import com.liebreichsoftware.zeroleak.domain.Severity;
import com.liebreichsoftware.zeroleak.domain.SpanMatch;
import org.jetbrains.annotations.NotNull;

import java.util.List;

/**
 * Live multi-language IntelliJ Platform inspection detecting exposed EU PII and cloud/API secrets
 * while typing across all JetBrains IDEs (source code, .env, .json, .yml, .sql, .csv, .md, .xml).
 * <p>
 * 100% local JVM execution — zero network egress, DumbAware for zero indexing delay.
 */
public final class ZeroLeakInspection extends LocalInspectionTool implements DumbAware {

    @Override
    public @NotNull String getShortName() {
        return "ZeroLeakSecretAndPiiLite";
    }

    @Override
    public @NotNull PsiElementVisitor buildVisitor(@NotNull ProblemsHolder holder, boolean isOnTheFly) {
        return new PsiElementVisitor() {
            @Override
            public void visitFile(@NotNull PsiFile file) {
                super.visitFile(file);
                if (!file.isPhysical()) {
                    return;
                }
                VirtualFile vFile = file.getVirtualFile();
                if (vFile == null || vFile.isDirectory()) {
                    return;
                }

                Project project = file.getProject();
                String relativePath = computeRelativePath(project, vFile);
                if (!ZeroLeakFileFilter.isScannable(relativePath, vFile.getLength(), vFile.getFileType().isBinary())) {
                    return;
                }
                if (!MarketplaceLicenseGuard.isExecutionPermitted()) {
                    return;
                }

                String text = file.getText();
                if (text == null || text.isBlank()) {
                    return;
                }

                String salt = ZeroLeakAuditService.getInstance(project).getProjectSalt();
                List<SpanMatch> spans = PiiSecretDetector.scanText(text, salt, AllowlistConfig.EMPTY);
                int textLen = text.length();

                for (SpanMatch span : spans) {
                    if (span.absStart() < 0 || span.absEnd() > textLen || span.absStart() >= span.absEnd()) {
                        continue;
                    }
                    ProblemHighlightType highlightType = mapHighlightType(span.severity());
                    // Never expose raw plaintext in tooltip/inspection descriptions — masked preview only
                    String message = "[ZeroLeak Lite " + span.severity().name() + "] "
                            + span.ruleName()
                            + " detected (" + span.maskedPreview() + "). "
                            + span.remediationHint();

                    holder.registerProblem(
                            file,
                            message,
                            highlightType,
                            TextRange.create(span.absStart(), span.absEnd()),
                            new RedactSecretQuickFix(span.ruleId(), span.redactionPlaceholder()),
                            new RedactAllInFileQuickFix()
                    );
                }
            }
        };
    }

    private static ProblemHighlightType mapHighlightType(Severity severity) {
        return switch (severity) {
            case CRITICAL -> ProblemHighlightType.GENERIC_ERROR;
            case HIGH -> ProblemHighlightType.WARNING;
            case MEDIUM, LOW -> ProblemHighlightType.WEAK_WARNING;
        };
    }

    private static String computeRelativePath(Project project, VirtualFile vFile) {
        String basePath = project.getBasePath();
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
