package com.liebreichsoftware.zeroleak.intellij;

import com.intellij.codeInspection.LocalQuickFix;
import com.intellij.codeInspection.ProblemDescriptor;
import com.intellij.openapi.editor.Document;
import com.intellij.openapi.project.Project;
import com.intellij.psi.PsiDocumentManager;
import com.intellij.psi.PsiElement;
import com.intellij.psi.PsiFile;
import com.liebreichsoftware.zeroleak.domain.AllowlistConfig;
import com.liebreichsoftware.zeroleak.domain.RedactionEngine;
import org.jetbrains.annotations.NotNull;

/**
 * 1-click Quick-Fix redacting all verified ZeroLeak secret &amp; EU PII findings
 * in the current file in a single deterministic back-to-front pass.
 */
public final class RedactAllInFileQuickFix implements LocalQuickFix {

    @Override
    public @NotNull String getName() {
        return "Redact all ZeroLeak secret & EU PII findings in this file";
    }

    @Override
    public @NotNull String getFamilyName() {
        return "ZeroLeak: Redact all secrets & EU PII in file";
    }

    @Override
    public void applyFix(@NotNull Project project, @NotNull ProblemDescriptor descriptor) {
        PsiElement element = descriptor.getPsiElement();
        if (element == null) {
            return;
        }
        PsiFile psiFile = element.getContainingFile();
        if (psiFile == null) {
            return;
        }
        PsiDocumentManager docManager = PsiDocumentManager.getInstance(project);
        Document document = docManager.getDocument(psiFile);
        if (document == null || !document.isWritable()) {
            return;
        }

        String salt = ZeroLeakAuditService.getInstance(project).getProjectSalt();
        RedactionEngine.RedactionResult result = RedactionEngine.redactText(
                document.getText(),
                salt,
                AllowlistConfig.EMPTY,
                null
        );
        if (!result.changed()) {
            return;
        }

        document.setText(result.redactedText());
        docManager.commitDocument(document);
    }
}
